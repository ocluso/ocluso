# ocluso

Stores API credentials in a secure store and supplies them to the commands that need them. You can
check whether a credential works and see when Ocluso supplied it.

- Values live in the macOS Keychain (Linux: Secret Service), in **1Password**, or where your team
  already keeps them: Vault, AWS, Google Cloud, Azure, Bitwarden, Doppler, Infisical, Keeper, Proton Pass, Dashlane or LastPass. Metadata (names, dates, policy) is in
  `~/.config/ocluso/tokens.json` and never contains a value.
- After setup, linked commands such as `tofu plan` and `gh pr list` receive credentials in their
  own environment through Ocluso's command wrappers.
- Ocluso masks recognized credential values in standard output and standard error as `[REDACTED:NAME]`.
  Files the command writes, including debug logs and saved plans, can still contain credentials.
- Shows expiry (read from GitHub, GitLab and JWTs), rotation policy, and validity checks,
  with cron-friendly exit codes.
- Claude Code, Codex, Cursor, Claude Desktop, Gemini CLI, Windsurf, VS Code, opencode, JetBrains (Junie), Zed, Cline, Amp and goose pick it up automatically. The rule is code that runs before each
  command, not a line in the agent's prompt, so obvious attempts to read a value
  fail with a pointer to the right command. This is a strong seatbelt, not a wall: a determined
  program running as you can still reach the keychain ([threat model](docs/THREAT_MODEL.md)).
- `ocluso setup` lists every file it would change and asks before it changes one, and `ocluso teardown` puts
  them back as they were. At that question you can leave your terminal as it is and connect only your AI agents
  ([how](#without-shims-in-your-terminal)).
- Includes a macOS menu-bar app and a small [Raycast extension](raycast/README.md) to see which keys need attention and to add or replace one.

## Install

```bash
brew install ocluso/tap/ocluso     # macOS and Linux
```

Installed from `deeajayi/tap`, before the project moved? Homebrew moves the tap to the new name by itself.
Homebrew 7 then wants it trusted once more: `brew trust ocluso/tap`.

On Linux, also install `secret-tool` (`apt install libsecret-tools`). Binaries are attached to
each [GitHub release](https://github.com/ocluso/ocluso/releases).

To check that a downloaded archive was built by this repository's release workflow and not changed since
(0.16 and later, with the [GitHub CLI](https://cli.github.com)):

```bash
gh attestation verify ocluso_*.tar.gz --repo ocluso/ocluso
```

The macOS app, with the CLI (macOS 14 or later):

```bash
brew trust ocluso/tap        # Homebrew 7 and later ask for this once
brew install --cask ocluso/tap/ocluso-app
```

Or [download Ocluso.zip](https://github.com/ocluso/ocluso/releases/latest/download/Ocluso.zip), unzip it and move
Ocluso to Applications. It is signed and notarized by Apple. The app has its own copy of the CLI; install the CLI as well
to use `ocluso` in a terminal.

To build from source, use the Go version listed in [`go.mod`](go.mod) or later. On macOS, the app
and Touch ID helper also need the Xcode Command Line Tools.

```bash
git clone https://github.com/ocluso/ocluso && cd ocluso
./install.sh            # CLI → ~/.local/bin/ocluso, app → ~/Applications/Ocluso.app
```

Use `./install.sh --no-gui` for the CLI only.

### New versions

Only the latest release gets security fixes ([SECURITY.md](SECURITY.md)), so ocluso says when there is a newer one: in
your terminal after a command you typed, at most once a day, and in the app under **Needs you**. It names what updates
the copy you have, and never downloads or installs anything itself:

| Installed with | Update |
|---|---|
| `brew install ocluso/tap/ocluso` | `brew update && brew upgrade ocluso` |
| `brew install --cask ocluso/tap/ocluso-app` | `brew upgrade --cask ocluso-app` |
| `Ocluso.zip` or a CLI archive | download it again from [the latest release](https://github.com/ocluso/ocluso/releases/latest) |
| `./install.sh` | `git pull && ./install.sh` in the folder you cloned |

- **What it sends.** At most once a day, in the background, a request to GitHub for the page of the latest release. It
  is the same for everybody: nothing about you, your keys or your computer, not even which version you have. As with
  any web page, GitHub sees the address it comes from. Of the answer, only the version number is used.
- Linked commands, `ocluso run`, scripts, CI, MCP and AI agents never ask and never show it. Offline, nothing is said.
- `ocluso updates off`, or the app's Settings › General, turns it off. `ocluso updates` shows what is known.
- For managed computers, `OCLUSO_NO_UPDATE_CHECK=1` turns it off whatever the setting says, for example in
  `/etc/zshenv`. An app opened from the Dock doesn't read shell files: `launchctl setenv OCLUSO_NO_UPDATE_CHECK 1` at
  login does it for the Mac app.

**Uninstall.** Run `ocluso uninstall`. It shows a plan and asks first (`--dry-run` only shows it). Then it

1. puts your keys back in plain text where they were: shell files, `.env` and other config files, MCP settings, the logins
   of gh, npm, aws, docker and terraform, kubeconfig, key files and SSH keys;
2. takes away what else ocluso added: its lines in `~/.ssh/config`, commit checks, decoys, `ocluso lockdown`'s settings;
3. stores the keys in your keychain so that they can be read without ocluso
   ([why that is needed](#standard-keys-are-encrypted-mac-signed-ocluso)), also those behind Touch ID;
4. looks again, and only when nothing needs ocluso any more does it disconnect your shell and AI tools, as `ocluso teardown` does.

- If a step fails, it stops there. Ocluso is still connected, so everything goes on working, and the next run goes on from there.
- A file that git has is left alone, because a plain key in it could end up in a commit. `--in-git` writes it anyway.
- A file that changed since you approved it is left alone too. If something can't be put back, nothing is changed until you
  see to it, or say `--anyway`; that thing then stops working without ocluso.
- Keys in the [Vault](docs/BROKER.md) come back with a script of their own: `ocluso broker uninstall`.
- What doesn't come back: entries deleted from your shell history, commands taken out of Claude Code's settings, and keys
  that were replaced. An MCP server that had no `args` has an empty list now. Ocluso only knows the files it changed or you
  approved; look through other projects for `ocluso://` yourself.

No stored key and no program is deleted. It ends by saying how: `brew uninstall --cask ocluso-app` and `brew uninstall ocluso`, or delete
`~/.local/bin/ocluso` and `~/Applications/Ocluso.app`. Delete `~/.config/ocluso` last: it holds the list of your key names, the
activity log, and setup's copy of any file that is gone since.

### Coming from tokenward

ocluso was called tokenward until December 2026. To switch on a machine that has it:

```bash
tokenward teardown                           # remove the old shell and agent integration
ocluso migrate --from-tokenward              # copy tokens, settings and the audit log
ocluso setup                                 # integrate again under the new name
ocluso migrate --from-tokenward --remove-old # once all is well: delete the old stored values
```

Rename any `.tokenward.toml` to `.ocluso.toml` and run `ocluso trust` in that repository.

## Quick start

Use a GitHub personal access token with GitHub CLI (`gh`). Enter the token at the hidden prompt,
then review and approve the proposed shell changes.

```bash
ocluso add GITHUB_TOKEN --for gh
ocluso setup --only shell
```

Run both commands in a new terminal.

```bash
gh api user --jq .login
ocluso log GITHUB_TOKEN
```

The first command prints your GitHub username. Look for the new `gh api user` entry in the audit log
to confirm that Ocluso supplied `GITHUB_TOKEN`. See the [GitHub guide](docs/integrations/github.md)
for other GitHub CLI setups.

To set up or join a shared project, run `ocluso` in its folder. See [per-repo setup](#per-repo-declaration).

### Move existing credentials

In a project directory, preview what Ocluso found in your shell startup files, the project's `.env`,
and supported MCP server settings.

```bash
ocluso start --dry-run
```

Review the preview, then run `ocluso start` and approve the plan to store the keys, check them with their
providers, and remove eligible plaintext copies. Ocluso reports anything it leaves in place, including
duplicate definitions and files tracked by Git. Use `--skip NAME` to leave a key where it is, or
`--for NAME=node` to choose the command that receives it.

Use `ocluso report` for a read-only inventory of plaintext credentials, or `ocluso report --summary`
for [counts without names](docs/COMPANIES.md).

The report counts a key only when Ocluso is sure of it: it is the value of a key you stored, it has a
service's key format (such as GitHub's or OpenAI's), or it is a private key. A value that only its
variable's name says is a key (`INTERNAL_API_KEY=9f8a…`), or a password typed into a command, is listed
apart under **Possible keys**, with why, and is not counted. In `--json`, `total` and each place's
`keys` and `items` are sure keys only; possible ones are in `possible_keys` and `possible`.

Step-by-step guides for AWS, Google Cloud, Terraform, Pulumi, Kubernetes, Docker, GitHub, GitLab, Node,
Python and AI SDKs, databases, Stripe, deploy platforms, Heroku, AI agents, IDEs, 1Password, Vault and other
secret managers, SSH keys, version managers, scripts and cron, and log tools:
[docs/integrations](docs/integrations/README.md).

### Commands

| | |
|---|---|
| `add NAME` | Store a value: hidden prompt, piped stdin, `--from-env[=VAR]`, or `--from-rc FILE:LINE` (a line `cleanup --dry-run` lists). Options: `--env VAR`, `--provider`, `--for cmd,…`, `--expires DATE\|30d`, `--rotate-every 90d`, `--warn 14d`, `--no-agents`, `--check-cmd`, `--check-url`/`--check-header`, `--with OTHER`, `--api-url` |
| `edit NAME` | Change metadata (same options, plus `--agents`, `--clear-check`) |
| `add NAME --aws-profile P` / `login NAME` | Stand for an AWS profile (SSO, assumed role…): each use gets temporary credentials through the `aws` CLI, and nothing is stored. `login` signs in again |
| `add NAME --from REF` / `sources` | Use a key kept in another secret manager (1Password, Vault, AWS, Google, Azure, Bitwarden, Doppler, Infisical, Keeper, Proton Pass, Dashlane, LastPass). Ocluso keeps only the reference. `sources` lists them with an example |
| `import [FILE…] [--only NAME,…] [--clean]` | Copy credentials from `.env`, `.npmrc` or `~/.aws/credentials` into the store. The files are not changed, unless you add `--clean`: then the values ocluso holds leave them, and npm, AWS tools and your app get the keys from ocluso. What can't be taken out safely stays, with the reason. Humans only |
| `convert [FILE…]` | Move the keys in `.env` into ocluso; the file keeps `VAR=ocluso://NAME`. `--example` writes `.env.example`. Humans only. See [below](#keys-in-env-files) |
| `convert FILE` / `run --file FILE -- CMD {}` | The same for `.tfvars`, `.npmrc`, `.yarnrc.yml`, Compose and [any other config file](#keys-in-other-config-files) |
| `keep FILE…` / `ssh` | Take in a key that is a file: an SSH key, `.pem`, `.p8`, `.p12`, a service account. See [below](#key-files-and-ssh-keys). Humans only |
| `dotenv [FILE…] [--json]` | Which keys the env files here refer to, and which are still plain text |
| `providers` | What ocluso can do with each service's keys: check, identity, scopes, expiry, rotate, cancel |
| `rotate NAME --auto` | GitLab only: GitLab replaces the token itself and revokes the old value at once |
| `rotate NAME [--check]` | Replace the value and record the rotation date. With `--check`, a rejected value is not stored. A key kept in Vault, AWS, Google Cloud, Azure, Doppler or Infisical gets the new value [written there](#writing-to-a-manager) |
| `replace [NAME…]` | Go through the keys that were taken out of plain-text files and never replaced: a new key, the old one ended, and the provider asked with the old value. `--list` only lists. Humans only. See [below](#replacing-keys-that-were-in-plain-text) |
| `rm NAME` | Delete from the keychain and metadata |
| `list [NAME…] [--all] [--quiet] [--json] [--exit-code]` | Does each key work, when does it run out, who uses it. `--all` shows every detail. No network calls |
| `check [NAME…] [--quiet] [--json]` | Live validity check |
| `run [-t NAME]… -- CMD` | Run with tokens in the child's environment; output masked |
| `copy NAME` | Clipboard, auto-cleared after 30s. Humans only |
| `send NAME PLACE` | Put a key into GitHub's secrets (`github:OWNER/REPO`), Vercel, Cloudflare Workers, GitLab, Netlify, Fly.io, Railway, Supabase or a Kubernetes Secret (`k8s:CONTEXT/NAMESPACE/SECRET`), and keep that copy in step. Humans only. See [below](#copies-in-github-kubernetes-and-other-places) |
| `move --save` / `move FILE` | Set up your keys [on a new computer](#a-new-computer). Humans only |
| `project init [KEY…]` / `project check` | `.ocluso.toml`: per-repo token names, safe to commit. Without names, `init` lists the keys the code reads and asks which to write down. `--agents-md` also adds a section to the repo's AGENTS.md |
| `trust [DIR\|FILE] [--yes]` / `untrust [DIR\|FILE]` / `trust --list` | Approve a repo's `.ocluso.toml` and the references in its `.env` on this machine. Nothing they ask for is injected before that. Humans only |
| `shims [list\|sync\|add CMD\|rm CMD]` | Commands that get tokens automatically. `shims optional CMD` lets one run [without a key that can't be read](#when-a-key-cant-be-read) |
| `programs [allow CMD [PROGRAM]\|forget CMD]` | Which program each of those names is. Another one with that name asks once |
| `setup` / `teardown` | Integrate shell + agents / undo that; keys stay in ocluso (to leave it: `uninstall`). Both list the files they would change and ask first; `--diff` (or `d` at the prompt) shows every changed line, `--dry-run` only previews. `setup --agents-only` (or `a` at the prompt) leaves your terminal as it is |
| `uninstall [--dry-run] [--in-git] [--anyway]` | Put every key back where it was, then disconnect. Shows the plan and asks first. Humans only. See [Install](#install) |
| `hacked` / `hacked --cancel [NAME…]` | A break-in? Every key, the worst first, and cancel them at once. Humans only. See [below](#after-a-break-in) |
| `alerts` / `alerts ok` | Did something new use a key, or was anything refused? Humans only. See [below](#when-something-new-uses-a-key) |
| `logins` / `logins move [gh\|npm\|aws\|docker\|terraform]` | Take over the logins those programs keep themselves. Humans only. See [below](#logins-of-gh-npm-aws-docker-and-terraform) |
| `rules` / `rules --json` / `rules init` / `rules test -- CMD` / `rules test --replay 7d` / `rules apply` / `rules lock` / `rules report` / `rules suggest` | What a key may do: reads go through, secrets and releases ask, at set times or how often. See [below](#rules-what-a-key-may-do) |
| `remote` / `remote refuse` | What keys get in a session that came in over SSH: handed out with an alert, or refused. See [below](#keys-used-over-ssh) |
| `lock` / `lock DIR --every 1h` / `lock DIR --off` / `lock --list` | Every key used in a folder asks for Touch ID, once per window. Alone: close every open window now. See [below](#touch-id-once-an-hour) |
| `pause --session ID` / `pause --agents` / `pause --list` | Stop giving keys to one agent conversation (its `session` in `ocluso log --json`), or to all agents, new conversations too. Terminals keep working; refusals are logged as `paused` |
| `resume --session ID` / `resume --agents` / `resume --all` | Give paused agents their keys again. Humans only |
| `protect [NAME…]` | Make production and admin keys, and GitHub keys that can push, ask before they are used. Humans only. See [below](#production-and-admin-keys-and-github-keys-that-can-push) |
| `level [NAME…] [--json]` | How careful ocluso is with each key (Standard, Ask, Never handed out, Vault), the highest level it could reach, and why not. See [below](#how-careful-levels) |
| `level --floor ask` | Every key is at least this; new keys start there. Anyone may raise it; lowering it is for people, with Touch ID from Ask up |
| `edit NAME --level never-handed-out` | Choose one key's level. AI agents may raise it; lowering is for people, takes Touch ID from Ask up, and is logged |
| `cleanup [FILE:LINE…] [--dry-run] [--yes] [--json]` | Remove shell-file lines, history entries and commands saved by Claude Code whose key ocluso already stores. Asks first. Humans only |
| `cleanup --typed [HISTORY-FILE] [--dry-run] [--yes] [--json]` | Show the commands in your shell history that hold a key, as dots, also a key ocluso doesn't store, and delete them. Asks first; can't be undone. Humans only |
| `running [--json]` | Programs and Docker containers, also stopped ones, holding keys ocluso didn't give them, with the fix for each. Names only. See [below](#what-holds-a-key-right-now) |
| `unset NAME…` | Unset a key's variable in every open zsh and bash terminal, at its next prompt. For a key you exported by hand. Humans only |
| `integrations [--json]` | Which tools and MCP servers are connected, and which are missing |
| `agents [add PROGRAM\|remove PROGRAM]` | The AI tools that use your keys. `add` names one ocluso doesn't know, which counts as you until then |
| `where [NAME…] [--json]` | Which folders use each token |
| `impact NAME [--json]` | What replacing a key touches, and the steps |
| `guard -- 'CMD'` | Would the agent guard block this? |
| `log [NAME] [--since 24h] [--agents] [--event E] [-f] [--json]` | Audit trail: who used which token, when, for what |
| `doctor [--json [--progress]]` | Is everything working, and if not, what to type. With `--progress`, a line of JSON as each group of checks starts, and the result as the last line |
| `commit-check [--install\|--remove] [--json]` | Look for keys in the staged changes, or before every commit in this repository |
| `completion zsh\|bash\|fish` | Tab completion |
| `kube` / `kube move` / `kube protect CONTEXT` | Keep the logins in your kubeconfig in ocluso, and agents out of a cluster. See [Kubernetes](#kubernetes) |
| `policy [--json]` | Rules your company set on this machine, if any |
| `mcp add [TOOL]` / `mcp` | Connect one more AI app / the MCP server those apps start |

### Cleaning up after an import

Once a token is stored, the old plain-text copies can go:

```bash
ocluso cleanup --dry-run          # what would be removed, and which programs still hold it
ocluso cleanup                    # asks separately about each kind of place
ocluso cleanup ~/.zshrc:19        # just this line
```

- **Shell files:** a line is removed only if it does nothing but set that variable to exactly
  the value ocluso stores, and nothing else in your startup files uses or sets it. The line
  becomes `: # NAME is now in ocluso`. Anything else is listed and left to you, and so are
  `.env` files unless you name the line. No copy of the file is kept, because it would hold
  your other secrets.
- **Shell history** (zsh, bash, fish): entries containing a stored value are deleted for good.
  Only long, distinctive values are searched for, so a password like `postgres` is skipped.
  An open terminal keeps its own copy, which Ctrl-R still finds: zsh and bash load the cleaned files
  again at their next prompt. A key typed in an open terminal can be saved after the cleanup, so run
  it again to check.
- **Keys typed in a command that ocluso doesn't store:** `ocluso cleanup --typed` shows those commands, with the
  keys as dots, and deletes them if you say yes. Replace each key at its provider first: once the command is
  gone, nothing says which key it was.
- **Commands Claude Code saved:** "Yes, and don't ask again" writes the whole command, with any key in it, to
  `.claude/settings.local.json` in the project. `cleanup` takes such commands out of the `allow` list there and in
  `settings.json`, in every project Claude Code remembers, and leaves the rest of the file as it is. Claude Code
  asks again the next time. If a key in the command is not in ocluso, `cleanup` asks about it separately, and
  `--yes` leaves it alone. Passwords are found where the command names them (`PGPASSWORD=`, `--token`,
  an `Authorization` header); others can be missed. If git has the file, its history may keep the key.
- **Setup's backups** of files it edited are blanked too, also of keys in a known format that ocluso doesn't
  store. If such a key is no longer in the file either, `cleanup` asks first, and `--yes` leaves it alone.
- **Open terminals** (zsh, bash) unset the variable at their next prompt. For one that was only set by
  a command in your history, `cleanup` asks first. To do just this: `ocluso unset NAME`. Close fish
  terminals, and any opened before an `ocluso setup` that includes this.
- **Running programs** keep their copy until restarted. The list shows names only, and macOS
  hides system programs from it. `ocluso running` shows every program and container that holds a key.
- Terminal scrollback can't be reached: clear it yourself (Cmd-K).

Programs that relied on the export stop getting it. Bind them first with
`ocluso edit NAME --for COMMAND`. Then replace the value, because it was in plain text: `ocluso replace`.

### Keys in .env files

```bash
cd my-app
ocluso convert          # shows the plan, asks once
npm run dev             # works as before, with the real keys
```

`convert` stores each key and leaves a reference in its place, so the file is safe to show to
an AI agent:

```bash
PORT=3000
STRIPE_KEY=ocluso://MY_APP_STRIPE_KEY
```

- **Only the values change.** Comments, quotes, order, line endings and permissions stay. A
  value is replaced after its stored copy was read back, in one step, and no plain copy is kept.
- A key ocluso already has is reused. A new one is named after its folder, so a key that came
  with a cloned project never becomes "your" `OPENAI_API_KEY` elsewhere. An empty or placeholder
  line uses your stored key of that name, or asks you for one.
- Ordinary settings stay. So does anything programs read differently (`$`, `\`, `#`, several
  lines, set twice), and ordinary values like `postgres`, which would be hidden all over a
  program's output. The plan gives each reason. Choose such variables yourself with `--only VAR`.
  A name that says what else it holds counts as a setting, here, in shell files and in commit
  checks alike: `OAUTH2_TOKEN_ENDPOINT`, `TOKEN_HOST`, `..._URL`, `_URI`, `_ID`, `_SCOPES`, `_REGION`,
  `_ISSUER`, `_EXPIRES`. Its value is still a key if it has a known key format.
- **A variable that `.env.test` or another mode file sets too stays**, and so do AWS keys. In the
  environment they would win over those files, and over your AWS profile, for everything `npm`
  starts. If such a file appears later, the shim stops setting that variable; `ocluso run` still does.
- The plan warns about things in the folder that read `.env` themselves (a Makefile, direnv,
  Compose, scripts that source it) and would get the reference as if it were the key.
- `--dry-run` only shows the plan. `--yes` doesn't ask, leaves out what the plan warns about, and
  gives no stored key to an empty line, unless `--only` names the variable. To go back: `ocluso copy NAME` and paste
  it over the reference.
- **Keys nobody wrote down.** In a project, `ocluso` and `ocluso project check` also name keys that the code or
  `.env.example` reads and that neither ocluso nor the env files here have, with file and line. It only looks at the code's text, so it
  can't tell which are optional. `ocluso convert --need STRIPE_KEY` asks for one and links it to the project.
- `ocluso convert --example` writes `.env.example` with names and references but no values, for
  teammates.

**Then the keys are replaced.** A converted key is still the same key. Its old value is in git history, backups, CI
and teammates' copies, and works there until the provider has a new key and refuses the old one. At a terminal,
`convert` ends by listing the keys it moved and asks whether to replace them now; each key asks again before anything
changes. With `--yes`, in a script, or with `--json` (the field `replace`), it names them and asks nothing. See
[Replacing keys that were in plain text](#replacing-keys-that-were-in-plain-text).

**Starting the app.** `ocluso run -- COMMAND` fills in the references. `convert` also adds the
project's own runner (npm, pnpm, yarn, bun, uv, poetry or docker) when that is clear, as
`ocluso shims add npm` does, so you can leave out the prefix. `--no-shim` skips that.

- ocluso reads `.env`, then `.env.local`, in the current folder, or else at the top of the git
  repository. The later file wins. `--env-file FILE` (repeatable) names other files instead, and
  `--no-project` reads none.
- Only references are filled in. Everything else is left to your app's own loader, which
  leaves variables alone that are already set: checked with node's dotenv, `node --env-file`,
  Next.js, Vite, python-dotenv and Docker Compose's `${VAR}`.
- `-t`, `-e` and `ocluso use` win over the file. Without the prefix, a variable you set yourself
  wins too: `STRIPE_KEY=test npm test`.
- Package installs such as `npm install` and `yarn add` run dependency scripts. Ocluso withholds
  these app credentials from installs by default. See [npm install and credentials](#npm-install-and-credentials)
  for registry credentials and migrated npm logins.
- In a monorepo, `ocluso shims add node` gives each package the keys of its own `.env`.
- Any command can be linked that way, your own tools and scripts included: `ocluso shims add mytool`.
  Plain `mytool` then gets the keys of the project it is started in: those its approved
  `.ocluso.toml` names, and the references in its approved `.env`. `ocluso shims rm mytool` undoes it.
- Think before you link an interpreter such as `python3`. Everything it runs gets those keys,
  `python3 -m pip install` too. For npm, pnpm, yarn, bun, uv, poetry and docker, ocluso knows an
  install from a run and gives an install no keys; it can't know that for other commands.
- If a key is missing, `ocluso run` says which and doesn't start the command.

**A program started without ocluso gets the text `ocluso://MY_APP_STRIPE_KEY`.** So do programs that
read only the file: `dotenv` with `override: true`, python's `dotenv_values()`, and Docker's
`env_file:`. For Compose, list the keys under `environment:` as `- STRIPE_KEY`. The container then
has them in its environment, which `docker inspect` shows even after it stops, until it is removed.

**Your terminal says so before the program runs** (zsh and bash, 0.16 and later). The provider
would only answer "invalid API key". Ocluso says what to type instead:

```
$ node server.js
ocluso: this way node gets no keys: .env has only references (ocluso://…). Type instead:
  ocluso run -- node server.js      To have plain `node` get them: ocluso shims add node
```

- **Once per project and terminal**, and only for the usual ways to start a program: node, python,
  npm, make, `go run`, `docker compose up`, a script of the project such as `./bin/dev`, and the
  like. Not for `ls` or `git`, an install or a build. A linked command gets the keys, so nothing is said.
- If nobody approved the file on this machine, as in a project a teammate converted, the hint
  starts with `ocluso trust`. A folder with an approved `.ocluso.toml` and no `.env` gets the hint too.
- **It costs nothing you would notice.** For a command that starts no program, nothing is started and
  no file is read: about 15 millionths of a second in zsh and 30 in bash, measured on a busy Mac.
  For one that does, the folder's `.env` is read, which takes about a fifth of a thousandth of a
  second. Ocluso itself, about a fiftieth of a second, is asked only if that file has a reference,
  and then once per project and terminal.
- The hint never shows a key, a line of the file or a name from it. It repeats your command only
  if nothing in it looks like a key; else it says `ocluso run -- node …`.
- `export OCLUSO_NO_START_HINT=1` in your shell file switches it off. Terminals opened before an
  `ocluso setup` that includes this don't have it: `ocluso doctor` says when your shell file is older.
- **An AI agent's command** gets the hint after it failed (Claude Code, Codex, Gemini CLI, Cursor),
  once per conversation and project, so that it runs the command again the right way. It is told
  to ask you for `ocluso trust`, never to approve a file itself, and the hint gives it no key.
- **Where you still get only the provider's error:** fish; a program started by an IDE's run
  button, a script, cron or CI; a command after `sudo`, in a loop or in a shell function of yours;
  `cd DIR && COMMAND` in zsh; bash where something else already uses the DEBUG trap, unless that
  is bash-preexec; a terminal with `set -x` on. `ocluso running` lists the programs that have a
  reference in their environment where a key should be, whatever started them: an IDE's
  `envFile`, direnv. A program that read `.env` itself doesn't show there.

**The file is a request**, like `.ocluso.toml` below. `convert` approves the file it wrote.
References that came with a repository do nothing until you run `ocluso trust`, which shows
them, and a file that later points at another key must be approved again.

### Keys in other config files

**Four kinds of files work with the program's own variables.** The program is started as before:

```bash
ocluso convert terraform.tfvars     # shows the plan, asks once
tofu plan
```

| File | What it keeps | Started without ocluso |
|---|---|---|
| `terraform.tfvars`, `*.auto.tfvars` | a comment; tofu and terraform get `TF_VAR_name` | they ask for the value, or stop |
| `.npmrc` in a project that uses npm | `${NPM_TOKEN}` | the registry refuses you |
| `.yarnrc.yml` (Yarn 2 and later) | `${NPM_TOKEN}` | yarn stops and names the variable |
| `compose.yaml`, `environment:` entries | `${NAME:?start it with ocluso}` | Compose stops and names the variable |

- The key goes only to that program and to `ocluso run -- CMD`, in that folder. In a git repository
  subfolders count too, unless they are a project or repository of their own (for `.tfvars` they
  never do). `npm install` gets the registry's key and none of your app's; `npm run dev` gets it
  the other way round.
- The key is stored under a name with the folder in it, such as `MY_APP_NPM_TOKEN`. The variable in
  the file is `NPM_TOKEN`, or for Compose the service and the name: `DB_POSTGRES_PASSWORD`.
- A key stays, with the reason, if the program could quietly run without it or get the wrong one: a
  Terraform variable that has a default or is also set in another `.tfvars` file.
- pnpm ignores variables in a project's `.npmrc`. A variable for `~/.npmrc` would be open to every
  project you download. So both are left alone.
- tofu and terraform still write such values to their state file and saved plans.
- The key goes by the folder the program works in: `npm --prefix other`, `tofu -chdir=other` and
  `docker compose -f other/compose.yml` get what is linked there, or nothing. The same goes for the keys of a
  `.env` when a command gets them without `ocluso run`.
- What Compose loads by itself (`compose.override.yaml`, `include:`) is part of the approval.
- A container still gets the key in its environment, and keeps it for as long as the container
  exists, stopped or not: `docker inspect` shows it until the container is removed (`docker compose rm`
  removes the stopped ones). So `convert` also shows the lines that hand the key over as a
  [Compose secret](https://docs.docker.com/compose/how-tos/use-secrets/) instead, a file at
  `/run/secrets/NAME` (Docker Compose 2.6.1 or later): for a service built from your own code, which then
  reads that file, and for the `postgres`, `mysql`, `mariadb` and `mongo` images, which read it through
  their own `_FILE` variables. You paste them in and approve the file again; ocluso doesn't rewrite that
  part itself. A service that later asks for the same secret needs a new approval. The file is still
  in the container, so anyone who can use docker on that machine can read it there.

**Hidden keys and saved output.** Ocluso writes `[REDACTED:NAME]` where a key would show. That is
fine on a screen, but not in a file or pipe, so you get a warning there. `tofu state pull`, `tofu
output -json`, `docker compose config`, `helm template` and the like don't run at all then if they
get a key out of a config file, because their output is data. The message says how to save it.

**Any other file** (YAML, JSON, TOML, XML, HCL, INI, plain text) can hold `ocluso://NAME` as a whole value:

```yaml
database:
  password: ocluso://DB_PASSWORD
```

```bash
ocluso trust config.yml                              # once
ocluso run --file config.yml -- app --config {}      # {} becomes the path
ocluso run --file APP_CONFIG=config.yml -- app       # for a program that looks in a variable
ocluso run --file prod.tfvars -- tofu plan -var-file={}
ocluso run --file .env -- docker run --env-file {} my-image
```

The program reads the real file from a pipe (`/dev/fd/63`). Nothing is written to disk, and values
are escaped for the format. INI and plain text have no common escaping, so there a key with special
characters is refused. `ocluso convert config.yml` puts the references in for you.

**The pipe can be read once, by the program itself.** It has no file extension, can't be changed, and
paths inside it that are relative to the file don't work. A program that reads it again finds it
empty, and one that some tools start in turn (node's child processes, say) can't open it. ocluso tells you if
the program never read it, and reminds you of this if the program fails. It can't notice a second
read in a program that then succeeds, so try it once before you rely on it. For pip don't: without
its settings it quietly uses the public index.

A key that programs may only use through a stand-in can't go into a file, because the program would
get the real one. Neither can a key that another repository's approval added.

**These files are requests** too. What a repository brought along does nothing until you run
`ocluso trust FILE`, and you are asked again when a key is used in another place, or when anything in
`.npmrc` or `.yarnrc.yml` changes: a registry, proxy or plugin there decides who gets the key.

### Key files and SSH keys

```bash
ocluso keep --find                                   # key files in ~/.ssh and ~/Downloads
ocluso keep ~/Downloads/AuthKey_ABC123DEF4.p8         # shows the plan, then asks
ocluso run -t APPLE_KEY_ABC123DEF4 -- xcrun notarytool submit App.zip --key {}
ocluso keep ~/.ssh/id_ed25519                         # ssh and git go on working
ocluso keep --back ssh-ed25519                        # undo: write the file again
```

`keep` stores the file, reads it back, and only then deletes it, together with identical copies in the same folder. If
a shell file, `~/.gitconfig` or `~/.aws/config` still points at it, the file stays. Time Machine, iCloud and your
browser may keep a copy that ocluso can't reach.

**PGP private keys** are not kept: gpg guards them better. `keep` says how instead: in gpg's own keyring with a
passphrase (`gpg --import`, then `passwd` in `gpg --edit-key`), on a drive you keep unplugged, or on a hardware key such
as a YubiKey (`keytocard` in `gpg --edit-key`). `commit-check` stops a PGP private key, not a public key or a signature.

**Key files.** A command gets the path of a temporary copy that only you can read, in place of `{}` and in the key's
variable. It goes when the command ends. While the command runs, other programs of yours could read it. In
the output, the key and the file as base64 are hidden; other forms are not. Key files are
off-limits to AI agents unless you say `--agents`. An end date is read from the file if it has one, as certificates
do. Otherwise `--remind 365d` reminds you. An AWS `accessKeys.csv` becomes two ordinary keys.

**New SSH keys** are best made here: `ocluso ssh new github`, or **New SSH Key** in the app. The private half is never a
plain file. `ocluso ssh add NAME me@server` puts the public half on a server, `ssh test` signs in with that key and
nothing else, `ssh use` names it in `~/.ssh/config`, and `ssh sign` lets git sign your commits with it. To replace an old
key, use `--instead-of ~/.ssh/id_rsa`, then take it off the server with `ocluso ssh unadd`. Other servers on the same
`Host` line go on using the old key. If you delete a key that signs your commits, git's earlier signing settings come back.

**SSH keys** are never handed out. `keep` adds a few lines to `~/.ssh/config`, and from then on `ssh` and `git` ask
ocluso to sign. Every use is in `ocluso log`. `--no-agents` and `ocluso edit NAME --touch-id` work for them too. The
public half stays where the key was, so `ssh -i` and `IdentityFile` go on working, and a host is only offered the keys
it is set up for. The SSH agent you had before (the
system's, 1Password's) is still asked. If ocluso is ever missing, `ssh` skips those lines. A spare copy with a
passphrase of its own is offered, in case your keychain is lost. As with every SSH agent, programs running as you can
ask for a signature; `--touch-id` makes each one ask you. What reads the file itself (Ansible, Terraform's `file()`),
and programs that don't use `ssh` (some Git apps), need `keep --back`. Commits signed with the key go on working.

Key files are too large for the keychain's own tool. They are kept encrypted in `~/.config/ocluso/keyfiles`, each with
a key of its own that is in your keychain (or in 1Password, or behind Touch ID). `ocluso move` doesn't take them along.

### After a break-in

```bash
ocluso hacked                      # every key, the most dangerous first, with the page to cancel it
ocluso hacked --cancel --dry-run   # which ones ocluso can cancel by itself
ocluso hacked --cancel             # asks once, then cancels them all at the same time
```

- GitHub, GitLab, npm, Slack, Vercel, Buildkite and AWS let a key cancel itself. Ocluso then checks that it is
  really dead. Only a clear rejection counts, not a 403 that may come from a proxy. It says `STILL LIVE` if it isn't, and `NOT SURE` if the provider never knew the key, for example one for
  your company's own GitLab. For all others you get the page.
- **This can't be undone**, except at AWS, where the key is switched off and not deleted (the user needs the right
  `iam:UpdateAccessKey`). Everything that uses the key stops working. GitHub also sends you an email.
- A key that was replaced while you looked at the list, or that a colleague has already replaced in your secret manager, is left alone.
- Left alone unless you name them: keys replaced since the break-in (`--since 7d` says when that was), and keys behind
  Touch ID.
- Cancelling is safe on a computer you don't trust. Making the new keys there isn't.
- Then the AI tools on the computer, Claude Code, Codex, Gemini CLI and opencode, with where to end their logins:
  for Claude, Log out of all devices at claude.ai/settings/account; for ChatGPT, Active sessions in its Security settings,
  which OpenAI says leaves out Codex CLI, so also `codex logout`; for Gemini CLI, its access at myaccount.google.com/linkedapps.
  opencode has only `opencode auth logout`, which signs out that computer alone. A tool whose login lay in a plain file is marked.

### When a new key appears in plain text

The Mac app tells you, once, when a key that wasn't there before turns up in a file any program can read:

- your shell files and shell history, and commands Claude Code saved
- `.env`, `.tfvars`, `.npmrc`, `.yarnrc.yml` and compose files, and MCP settings, in projects Ocluso or Claude Code knows
- your own MCP settings
- kubeconfig, and the logins that AWS, Docker, Terraform, npm, gh, Hugging Face, PyPI, Vercel, Wrangler, gcloud and az keep in files
- `~/.netrc` and `~/.git-credentials`

What was there at the first look is not news: **Clean up** lists it. Switch it off in Settings > Alerts.
Only keys Ocluso is sure of are news; a possible key (see `ocluso report` above) is not.

An **open terminal** (zsh, bash) says it itself, at the next prompt after you export a key there, with the command that moves
it. Terminals opened before an `ocluso setup` that includes this don't. `export OCLUSO_NO_ENV_NOTE=1` in your shell file
switches it off.

- Left out: temporary AWS keys, clusters on your own computer (kind, minikube), keys direnv loads, temporary folders, and
  projects in Desktop, Documents or Downloads, where macOS would ask you first. Kubeconfig needs `kubectl` installed.
- It can take a minute or so, and a project new to Ocluso up to an hour. Only the app watches; while it is closed, nothing
  does, and you hear of it when it opens again.
- Ocluso remembers names and places only, in `~/.config/ocluso/plain.json`. All of this stays on your computer.

### When something new uses a key

The Mac app tells you when a program or an AI agent uses a key for the first time, and when one is refused. `ocluso alerts`
shows the same in a terminal: which key, the command, the folder it ran in, and what started it, such as
`sh < npm install < zsh < Terminal`. The app also names the project and Claude Code's conversation.
`ocluso alerts ok` says it was you.

- Ocluso learns from its log, and watches for three days before something new is news. Two things are always news: what a
  package install starts (`npm install`, `npx`, `pip`…), and a program in a temporary folder.
- It sees what goes through ocluso. A program that reads the keychain itself sets off nothing; only keys behind Touch ID are
  safe from that. Malware can also pass for a program you use.
- For a Kubernetes login it names the cluster. Ocluso gives such a login only to the clusters it was saved for, so the
  address was checked already. Whether you wanted it used is still yours to say.
- All of this stays on your computer, unless you ask Claude (or Gemini) or look in your cloud account.

**Look in My Azure Account** (or AWS, or Google Cloud), or `ocluso alerts cloud`, looks whether your own account has the
cluster in the alert. It needs no AI. Ocluso runs `az`, `aws` or `gcloud` as you are signed in there, with commands that
only list. The button shows if that program is installed. "Not in" means not in the subscription, account or project the
program uses now. A Google cluster's address is only a number, so there it can also belong to somebody else.

**Ask Claude** in an alert, or `ocluso alerts ask`, gets you an opinion from Claude Code: whose address it is, who probably
started it, and what would settle it. The button shows if Claude Code is installed; everything else in an alert works without.
Without Claude Code, Gemini CLI gives it, and the button says **Ask Gemini**.

- Claude gets the address, the command, the folder, what started it, and what else used keys within ten minutes in the same
  conversation or folder. It gets names of keys, never a key. `ocluso alerts ask --show` prints it all and sends nothing.
- Claude can search the web and nothing else. It can't read files, run commands or answer the alert.
- Gemini is held to a Google search the same way, by Gemini CLI's own policy engine: ocluso gives it a policy at the
  administrator's level that allows the search and refuses every other tool, which is above anything your settings,
  extensions or your own policies say. No MCP server or extension starts. If your company has Gemini policies in
  `/Library/Application Support/GeminiCli/policies`, Gemini leaves ocluso's out, so ocluso doesn't ask it. Unlike Claude,
  your Gemini hooks and `~/.gemini/GEMINI.md` still apply.
- Not Codex: it has a switch for each tool but no list of the only ones allowed, and its releases add tools, so flags can't
  keep it to a web search.
- For a cluster at Azure, AWS or Google Cloud, Ocluso first looks in your own account as above, and tells Claude the answer.
- It is an opinion. The command in an alert was written by the program in question, and can try to mislead Claude.

### Decoy keys

Ocluso can't see a program read a file on its own. Decoys turn that blind spot into a signal: fake keys that look real
(Stripe, GitHub with its checksum, AWS, Anthropic, OpenAI), put where malware and nosy agents look first. Nothing
legitimate uses them, so any use ocluso sees is worth telling you about. They are off until you plant them:

```bash
ocluso decoy plant --dry-run   # every file and line first
ocluso decoy plant             # a .env.backup in this project, one line at the end of your shell history
ocluso decoy list              # 4 planted · none touched
ocluso decoy test              # what an alert looks like
ocluso decoy remove --all
```

- A project's decoy goes only in a file git ignores (`git check-ignore`), never under a name a framework loads (`.env`,
  `.env.local`…), and never in a file that is there already. History gets one line appended. `ocluso decoy plant aws`
  adds a `[prod-admin-old]` profile to `~/.aws/credentials`, `files` an `api-keys-old.txt` on the Desktop, and `keychain`
  two old-looking keys next to the ones ocluso keeps in your keychain; each only when you name it.
- The keychain ones are for programs that read the keychain without ocluso, which nothing can see on a Mac without
  Apple's own monitoring rights. Nobody knows their names, so a command that asks for one, or carries its value, comes from
  something that listed the keychain. A program that only takes the value away isn't noticed.
- A decoy used in a command (through the guard, a shim or `ocluso run`), in a request to an AI provider, in a commit or in
  a command's output is refused, logged as `decoy` and alerted, and an agent's conversation is paused. One click in the
  alert resumes it. An agent only opening a decoy file is logged quietly; searching for keys within ten minutes after
  makes it an alert. Your own terminal is not watched. Ocluso never revokes real keys by itself.
- `decoy remove` takes out exactly what was put in, byte for byte; a file that changed since is left alone and named.
- Ocluso keeps a hash of each decoy, never the value, and its own reports, scans and `log --leaked` know them. Malware
  that knows ocluso can still read its folder and tell decoys apart; decoys catch what doesn't.

### Many new hosts at once

One `tofu plan` over three regions can reach a dozen AWS addresses, one for each service and region. New hosts of one
program with one key at one company are one alert: *tofu with GITHUB_TOKEN reached 13 AWS addresses*.

```bash
ocluso alerts                    # each group with its hosts
ocluso alerts ok --group ID      # all of them; for a company Ocluso knows, its services from now on
ocluso alerts ask ID --group     # Claude's (or Gemini's) word on each host
ocluso alerts allowed            # what you allowed that way; --remove ID takes it back
```

- The company comes from the host's name: AWS, Google, Azure and the providers in `ocluso providers`. Anything else is
  grouped by its domain, and an answer for it covers only the hosts in the alert.
- **Fine: All AWS for tofu** answers the group, and from then on tofu with that key may reach AWS's own services without an
  alert. Only that program with that key.
- Names a customer picks, such as an S3 bucket or a function's address, are marked. Anybody can get one, so an answer for
  the company never covers them: a new bucket is an alert again.
- Ocluso sees host names only. A request to `s3.us-east-1.amazonaws.com` names its bucket inside, and one to
  `sqs.us-east-1.amazonaws.com` can go to somebody else's account; Ocluso can't look inside either. That was so before
  for any host it knew, and an answer for a company makes it so for all of that company's services.
- In the app, tick hosts and answer only those. **Ask Claude** (or **Ask Gemini**) ticks the ones it calls expected and says why for
  each; nothing is answered until you click.

### Hosts contacted while using a key

```sh
ocluso edit STRIPE_KEY --record-hosts   # off again: --no-record-hosts
ocluso where STRIPE_KEY                 # show the observed hosts
```

With `--record-hosts`, Ocluso records the hostnames that a command connects to through its local
proxy while the command has the credential. HTTPS traffic stays encrypted. The **Connected to** label
(**Sent to** before 0.15) lists these connections; whether the key itself went there is not known.
The hostnames also appear in the audit log and command traces.

- After three days of learning, a newly observed host triggers an alert in the app and appears in
  `ocluso alerts`. For an agent command, the trace also flags the host.
- The alert says whether the host is the provider's own, one you set for the key (`--api-url`), another provider's, or none
  Ocluso knows. It compares names with a built-in list and looks nothing up. A command can connect to several hosts, and
  the key doesn't have to go to each.
- Programs that ignore `HTTPS_PROXY` (some Go and Java programs, anything that opens its own sockets) are not seen. If
  you set a proxy yourself, Ocluso leaves it alone and notes nothing.
- AI agents can't switch it off.

#### Ask before a new host

```sh
ocluso edit STRIPE_KEY --ask-new-hosts          # off again: --no-ask-new-hosts
ocluso edit STRIPE_KEY --allow-host api.example.com
ocluso edit STRIPE_KEY --forget-host api.example.com
ocluso where STRIPE_KEY                         # what it may reach without a question
```

With `--ask-new-hosts`, a command that has the key connects to a host that is new for the key only after you said yes, in
Ocluso's own window, with Touch ID or your password. A yes is kept with the key, so each host asks once.

- **What passes without a question:** the key's own provider and the address you set for it (`--api-url`, `--base-url`), the
  hosts its commands connected to before you switched this on, and every host you said yes to. A yes for a company's own
  service, such as `ec2.eu-west-1.amazonaws.com`, covers that company's services for this key, never a name a customer
  picked there, such as a bucket.
- **What it costs:** a host the key may reach passes with one look in a list in memory. Measured on an M-series Mac, a
  connection through the proxy takes 0.2 ms with or without the question, and a command starts 3 to 4 ms later than with a
  plain key. Only a new host waits, for your answer.
- **Claude's opinion:** where Claude Code or Gemini CLI is installed, the window also says what it makes of the host
  ("Looks expected", "Can't tell" or "Looks wrong", and why). It is asked as `ocluso alerts ask` asks it: no tool but a web
  search, no key, and at most 15 seconds, during which the command waits. It is an opinion and can be wrong. Only your
  answer counts.
- **A no, or nobody to ask:** the command gets no connection to that host (HTTP 403 from the proxy), and Ocluso says so when
  the command has ended, with the `--allow-host` line that would allow it. Nobody is asked in the background, through the
  broker, or where Ocluso has no signed window to ask in (Linux, a build from source): there a new host is refused until
  you allow it with `--allow-host`.
- **AI agents** can't switch it off or allow a host. The list is one of the key's settings, so a host written into
  `tokens.json` by another program doesn't count.
- **Limits:** this sees what goes through Ocluso's proxy. A program that ignores or clears `HTTPS_PROXY`, opens its own
  sockets, or runs behind a proxy you set yourself is not asked about, and Ocluso says so each time for a proxy of your
  own. A host that passes can still be a way out: a key for GitHub can write a gist. For a key that must go to one place
  only, use a [stand-in](#programs-that-never-get-the-real-key).

### Production and admin keys, and GitHub keys that can push

When you type a key into `ocluso add` that is a live Stripe key, an OpenAI or Anthropic admin key, or has PROD, LIVE, ADMIN
or ROOT in its name, it gets the best protection there is: Touch ID at every use, or on a computer without it a
[stand-in](#programs-that-never-get-the-real-key) if the provider allows one, or else it is off-limits to AI agents. If you decline the prompt, the key is still
stored. `--no-touch-id` or `--agents` turns this off. GitHub keys with `admin:org`, `admin:enterprise` or `delete_repo`
count as admin keys.

**A GitHub key that can push code or change workflows** stays where it is, and ocluso's own
[rules](#rules-what-a-key-may-do) decide what it may do without a question. Someone who takes such a key can change a workflow
and have it print your repositories' secrets, so:

```toml
# what ocluso does for such a key, where your own rules say nothing about it
read    = "allow"           # gh pr list, git fetch, gh api GETs
write   = "touch-id 1h"     # git push, gh pr create and merge
admin   = "touch-id each"   # gh secret set, gh release create, git push --force, deletes, workflow runs
unknown = "touch-id 1h"     # whatever ocluso can't sort: tofu, curl, scripts
```

An approval of a write, or of a program ocluso can't sort, lasts an hour for that terminal or AI agent conversation, and
ends early when the screen locks or the Mac sleeps. Nothing asks when the key is added or protected. `ocluso rules explain` and `ocluso rules test -t NAME -- git push`
show it. That counts:

- a classic key (`ghp_`) or an OAuth key (`gho_`) whose last `ocluso check` showed `repo`, `public_repo`,
  `workflow`, `write:packages` or an `admin:` scope. Until it has been checked, ocluso assumes it can push.
- a fine-grained key (`github_pat_`). GitHub doesn't say what those may do, so ocluso assumes they can push. For one that
  can't: `ocluso edit NAME --read-only` (or `ocluso add NAME --read-only`), and ocluso leaves it alone.
- not GitHub App keys: `ghs_` and [`github-app://`](#keys-that-end-by-themselves) end within the hour by themselves. For a
  key that only scripts or CI use, an App is the better choice.

**Your own rules win.** Rules you signed with `ocluso rules apply`, in force and naming the key (`[key.GITHUB_TOKEN]`) or
`[provider.github]`, take the place of ocluso's. A file that isn't applied, was changed since, or is in watch mode can only make
them stricter: anything running as you can write that file, and watch mode is about your own rules. Off for one key:
`ocluso edit NAME --no-ask-to-push` (back on: `--ask-to-push`). AI agents can't switch it off or mark a key read-only.

**gh's own login** is different: gh uses it all day, and it can always push. When `ocluso logins move gh` takes it over in a
terminal, it goes behind Touch ID, sealed in the Secure Enclave, and asks once an hour for each terminal or AI agent
conversation for any use, also reads (`--every` changes that). From a pipe it only says so; `ocluso protect` does it later.

Keys that came from a pipe, a file or the app are left as they are, and so are the keys you stored before this version.
`ocluso protect` lists those and protects them once you say yes, and `ocluso protect NAME` does it for any other key. A key
that asks for Touch ID doesn't work in jobs that run while you are away. **Over SSH** nothing can ask: reads with such a GitHub
key go through, but a push or another change is refused until you make it at the Mac. With gh's login behind Touch ID, gh
over SSH doesn't work for that login at all ([keys that ask for Touch ID](#keys-that-ask-for-touch-id)).

What it doesn't cover, a seatbelt, not a wall:

- The rules hold for use through ocluso: shims, `ocluso run`, the MCP server. Until the keys that don't ask are sealed, a
  program that reads your keychain itself gets a GitHub key that only has rules. gh's login, sealed, isn't readable that way.
- ocluso sorts gh, git, aws and kubectl commands. Other programs linked to the key (`--for tofu`) are "unknown": they ask once
  an hour like a push, whatever they do with the key, reads too.
- While a window is open, a program running as you that passes for that terminal or agent can use the key for writes too.
- ocluso doesn't look the rights of a fine-grained key up anywhere, so one that is read-only asks for pushes it can't make
  until you mark it.

### How careful: levels

Instead of choosing between flags, choose one level per key:

| Level | What happens | Costs |
|---|---|---|
| **Standard** | Shims hand the key to the commands it is for; output is masked | Nothing |
| **Ask** | Touch ID before use, every time or once for a while. A person's `--level ask` also seals the value in this Mac's keychain | A touch per use or per window |
| **Never handed out** | Programs get a [stand-in](#programs-that-never-get-the-real-key) or a [key that ends within the hour](#keys-that-end-by-themselves) (AWS, Tailscale, Cloudflare), never the key | Only where the provider has one |
| **Vault** | The [broker](docs/BROKER.md) holds the key under its own macOS user | Your admin password to install it, and again after updates (`ocluso broker update`) |

```
ocluso level                                      # each key, what it could be, and why not
ocluso edit STRIPE_KEY --level ask                # one key
ocluso level --floor ask                          # every key at least (new keys start there)
```

The old flags are levels: `--touch-id`, `--every` and `protect` are Ask; `--stand-in`, `--short-lived`, SSH keys and AWS
logins are Never handed out. A key is at the highest of its own level, the floor and what its flags give. Where a level has
no way to work for a key (a GitHub token has no stand-in; the broker isn't installed), the key falls back to Ask:
ocluso asks for Touch ID before it hands the key out (shims, `run`, the MCP server; the broker, which can't ask anyone,
refuses it), and `ocluso level` says which tools and why. Without Touch ID (Linux) Ask can't be chosen.

AI agents may raise a level or the floor. Lowering one is for people, takes Touch ID from Ask up, and goes to the log with
the old and the new level. Versions before 0.16 don't know levels: one still running ignores a level that only asks first.

### Reading a settings file without its keys

```bash
ocluso view .env                                   # every value that may be a key is dots
ocluso view ~/.codex/config.toml --server github   # one MCP server's lines
ocluso view ~/.cursor/mcp.json --changes           # what ocluso changed in it, before and after
```

It shows `.env` files, shell startup files, and settings in JSON, TOML or YAML, and refuses others, such as a file that is a
key. It hides what may be a key by its name, its look or its place (an MCP server's `env` and `headers`), and rather too much
than too little. A password under a name that doesn't say so, in an ordinary word, can still be missed: look before you share a
screenshot. AI agents can't use it.

The Mac app shows the same on the pages of MCP servers and folders, and from Clean up. Before a key moves out of a `.env` file
or an MCP server, you see the file before, after, or only its changes. `--changes` and the app's *What changed* come from a
record in `~/.config/ocluso/changes`: the last 10 changes of each file, with the keys as dots.

### Logins of gh, npm, aws, docker and terraform

These programs keep a login of their own where any program can take it: in a file, or with `gh auth token`.

```bash
ocluso logins                  # what is there
ocluso logins move --dry-run   # what would change
ocluso logins move             # asks first
ocluso logins move aws:dev     # only one profile, registry or host
ocluso logins check aws        # which AWS keys still work (asks AWS)
ocluso logins restore gh       # undo
```

| | Afterwards | What changes for you |
|---|---|---|
| gh | gets its login from the shim. git asks ocluso, which answers only when git talks to github.com | `gh auth token` shows `[REDACTED]`. Programs that start gh by its full path, or use `git credential fill` (Git LFS is fine), are signed out. After a new `gh auth login`, gh uses that one; to keep it in ocluso: `ocluso logins drop gh`, then `ocluso logins move gh` |
| npm | gets the migrated token for `publish`, `whoami` and similar commands | installs require [an explicit request for this token](#npm-install-and-credentials). pnpm, yarn and bun are signed out. After a new `npm login`, npm uses that login |
| aws | every AWS tool and library gets a temporary key for an hour | temporary keys can't use IAM, and regions you have to switch on first may refuse them. For those: `ocluso run -t AWS_ACCESS_KEY_ID -t AWS_SECRET_ACCESS_KEY -- …` |
| docker | docker, podman, skopeo, crane and the like ask ocluso, each for the registry it talks to | programs in Python, Node or Java that read docker's file themselves, and apps that don't know your PATH, are signed out of these registries. A new `docker login -u NAME` for such a registry is kept in ocluso too. `docker logout` doesn't delete it: `ocluso logins drop docker:ghcr.io` does |
| terraform, tofu | ask ocluso, each for the host it talks to | `terraform login` keeps new logins in ocluso, `terraform logout` doesn't delete them: `ocluso logins drop terraform:HOST` does. The `tfe` provider doesn't ask: `ocluso run -e TFE_TOKEN=TERRAFORM_LOGIN_APP_TERRAFORM_IO -- terraform apply` |

A GitHub key of your own that you linked with `--for gh` is something else: gh keeps its own login next to it. Every gh
command gets your key and is in the log, except the ones about that login. `gh auth login`, `refresh`, `logout` and
`switch` run without your key, because gh refuses them otherwise. `gh auth token` and `gh auth git-credential` give gh's own
login to the programs that ask for it, such as the Claude app; an AI agent gets `[REDACTED]`.

These logins stay in this computer's keychain, also if your other keys are in 1Password, and `ocluso move` doesn't take
them along. Left alone, with the reason: several gh accounts, GitHub Enterprise, company npm registries, temporary AWS keys, and AWS
keys that AWS refuses, registries for which docker has a `credsStore` or another helper, registry passwords that end by themselves (Amazon ECR, Google, Azure), a Docker Hub
login made in the browser, and terraform if it already has a credentials helper. gh, npm and docker need ocluso's shims on your PATH, for gh and npm before the programs themselves. `logins restore aws:PROFILE` or `docker:REGISTRY` puts one
back. If nobody changed the file of docker or terraform since, it is again exactly what it was. If `GH_TOKEN` or a project's own token is there, gh and npm use that, as before. ocluso 0.9 and older refuse these logins.

Some logins can't be moved without breaking the program, so `ocluso logins` only shows them:

| | Why it stays | Better |
|---|---|---|
| Hugging Face | Python programs read the file themselves | `hf auth logout`, a read-only token as `HF_TOKEN`, and `ocluso run -t HF_TOKEN -- python …` |
| PyPI (`~/.pypirc`) | twine mostly runs in a virtual environment, where ocluso's shims don't reach it | a token for one project: `ocluso run -t TWINE_PASSWORD -- twine upload dist/*`, or `UV_PUBLISH_TOKEN` for `uv publish` |
| `uv auth login` | uv reads the file itself | `uv auth logout`, and `ocluso run` with `UV_INDEX_NAME_PASSWORD` |
| Vercel | vercel renews it and writes the new one back | `vercel logout`, then `ocluso add VERCEL_TOKEN --for vercel` |
| Wrangler | wrangler renews it and writes the new one back | `wrangler logout`, then `ocluso add CLOUDFLARE_API_TOKEN --for wrangler`; or `wrangler login --use-keyring` |
| gcloud | gcloud keeps and renews it itself | give other programs [a key for an hour](#keys-that-end-by-themselves). The gcloud login stays where it is |
| az, sign-ins (`~/.azure/msal_token_cache.json`) | az renews them and writes them back. On a Mac and on Linux this file is plain text | a Mac with Company Portal: `az config set core.enable_broker_on_mac=true` (az 2.91 or later, a preview), `az account clear`, `az login`, and the broker keeps them. Otherwise `az logout` where you don't need it |
| az, service principals (`~/.azure/service_principal_entries.json`) | az reads the secret from the file itself, and can't ask another program | `az logout --username APP_ID`. Azure's SDKs and terraform can get the secret from ocluso, with its client ID and tenant ID: `ocluso add AZURE_CLIENT_ID --pair` (terraform: `ARM_CLIENT_ID`) |
| az, `~/.azure/accessTokens.json` | left over from az before 2.30, which no newer az reads | delete it |
| Claude Code | it renews it and writes the new one back | Mac: it uses the keychain, unless that was locked, as over SSH. Then `/logout`, and `/login` in a terminal on the Mac itself. Linux: it has no other place, so `/logout` where you don't need it |
| Codex | it renews it and writes the new one back | `cli_auth_credentials_store = "keyring"` at the top of `~/.codex/config.toml`, then `codex login`. That deletes the file |
| Gemini CLI | it renews it and writes the new one back | `export GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true` in your shell file, then start `gemini`. That moves the login and deletes the file |
| opencode (`~/.local/share/opencode/opencode.db`, older `auth.json`) | it renews it and writes the new one back | it has no other place, so `opencode auth logout` where you don't need it. Newer versions copy `auth.json` into `opencode.db` and leave the file: once `opencode auth list` shows your logins, delete it |
| OpenClaw (`~/.openclaw/state/openclaw.sqlite`, and one per agent) | it renews its logins and writes them back | API keys can come from elsewhere: `openclaw secrets audit --check` lists those in plain text, `openclaw secrets configure --apply` moves them. Older `auth-profiles.json` and `credentials/oauth.json`: `openclaw doctor --fix`, then delete them |
| Hermes (`~/.hermes/auth.json`) | it renews it and writes the new one back | it has no other place, so `hermes logout` where you don't need it |
| Hermes (`~/.hermes/.env`) | Hermes reads its keys from it before your environment | take a key's line out, then `ocluso add NAME --for hermes` |

The keychain keeps the first three out of reach of programs that only search for files. A program running as you can still ask the keychain.
Google Antigravity keeps its login in the keychain, so there is no file to show.
After a break-in, `ocluso hacked` names these tools, with where to end their logins.

AI agents that use ocluso's guard are stopped from reading these files, and from commands that print such a login, like `hf auth token`.

### npm install and credentials

- **A registry token linked to npm.** With `ocluso add NPM_TOKEN --for npm`, `npm install` and its
  dependency scripts receive the token. Reference it as `${NPM_TOKEN}` in `.npmrc` and use a read-only
  registry token. To limit it to one project, see [a private registry in .npmrc](docs/integrations/node.md#a-private-registry-in-npmrc).
- **App credentials moved from `.env`.** Ocluso fills these references for app commands such as
  `npm run dev`. It withholds app credentials from package installs by default.
- **A migrated `npm login` token.** After `ocluso logins move npm`, Ocluso supplies this token to
  `npm publish` and `npm whoami`. For a private package install that needs it, run
  `ocluso run -t NPM_LOGIN -- npm install`.

### Keys that end by themselves

A stolen key that lasts an hour is worth little. Commands can get such a key while the one it is made from stays in ocluso or with the provider:

```bash
ocluso edit AWS_SECRET_ACCESS_KEY --short-lived                       # a temporary AWS key for every command
ocluso add AWS_ACCESS_KEY_ID --pair --short-lived --for aws          # a new AWS key: asks for both halves, stores both or neither
ocluso add AZURE_CLIENT_ID --pair                                     # an Azure service principal: client ID, secret and tenant ID
ocluso add GOOGLE_OAUTH_ACCESS_TOKEN --from gcloud://active --for tofu    # your gcloud sign-in
ocluso add AZURE_ACCESS_TOKEN --from azure://arm                      # your az sign-in, for scripts and REST calls
ocluso keep ~/Downloads/my-app.private-key.pem --name MY_APP          # a GitHub App's key…
ocluso add GITHUB_TOKEN --from github-app://APP-ID/MY_APP/OWNER/REPO --for gh   # …and tokens for one repository
```

`--short-lived` covers both halves of an AWS key. For AWS single sign-on, use `--aws-profile`. If no temporary key can be made, the command doesn't get the real one
instead. `azure://` gives an Azure access token from `az account get-access-token` (at most 60 minutes): for `arm`,
`graph`, `storage`, `keyvault`, `sql`, `devops` and a few more, or a host's `.default` scope, with `?tenant=` and
`?subscription=` if you like. Only scripts and REST calls can use it: Terraform's azurerm provider and az itself take no
access token, and sign in themselves (azurerm with `ARM_USE_CLI`). az's own sign-in stays in its plain-text file. Temporary AWS keys can't use IAM. Leave out `/REPO` for everything the GitHub App is installed on. AI agents may
use the token an app's key makes, not the key itself. A repository can't ask for keys of this kind.

**Tailscale and Cloudflare.** When `ocluso add` gets a Tailscale OAuth client (both halves) or a Cloudflare token that may
create tokens, it says what it can do and offers it. `ocluso report` lists the keys you have that could do it.

```bash
ocluso edit TAILSCALE_OAUTH_CLIENT_SECRET --short-lived                # commands get $TAILSCALE_API_KEY, for an hour
ocluso edit CF_MAKER --short-lived --like CLOUDFLARE_API_TOKEN         # tokens for the hour, with that token's rights
```

- The key they are made from asks for Touch ID from then on: once an hour in each terminal or AI agent conversation, and
  again after the screen locks. Without that, any program running as you could have ocluso make new keys.
- **Tailscale:** commands get an API access token as `TAILSCALE_API_KEY`, which the Terraform provider reads, in place of
  `TAILSCALE_OAUTH_CLIENT_ID` and `_SECRET` (the names `TS_API_CLIENT_*` work too). It has every scope of the client, and
  Tailscale ends it after an hour. Tools that need the client itself, such as `get-authkey` or the Kubernetes operator,
  can't use it: give them a client of their own.
- **Cloudflare:** when you turn it on, ocluso asks Cloudflare for the token's rights and makes tokens with the same rights,
  except making tokens. A token from the template *Create additional tokens* has no other rights, so name a token in
  ocluso that has the rights the new ones need, with `--like`. Each new token ends after an hour, and ocluso deletes it at
  the first use after that; one it misses stays in your list at Cloudflare, expired. They aren't tied to your IP address,
  because that takes another request and breaks when your network changes. To offer this, `ocluso add` asks Cloudflare
  about a token that you type at a terminal; from a pipe or a script it asks nothing.
- One key for the hour is used again while it has more than 15 minutes left and the approval is open; `ocluso lock` ends
  both. Each key made is in the log, as `mint`, never with its value.
- Limits: the key they are made from is still on this Mac. During an approval, a program running as you can have keys
  made, as it can use any key you opened. A key made for the hour works anywhere until it ends. An ocluso older than 0.16
  that is still running (an MCP server started before the update) can't read the key at all, rather than hand it out.

**HashiCorp Vault.** A Vault token in ocluso (`VAULT_TOKEN`, `hvs.`) can give each command a token of its own, made
from it, that ends within the hour. `ocluso add` offers it.

```bash
ocluso edit VAULT_TOKEN --short-lived --api-url https://vault.example:8200    # or with $VAULT_ADDR set
```

- The command's token is revoked as soon as the command ends, when ocluso waits for it (`ocluso run`, unless
  `--no-mask`); otherwise it ends after the hour. Vault revokes what was read with a token along with it, so
  credentials from `vault read database/creds/…` or `aws/creds/…` end with the command too.
- The token in ocluso asks for Touch ID once an hour in each terminal or AI agent conversation, and is sent only to the
  address it was set up with, never to the `$VAULT_ADDR` that a command finds. Changing that address takes a person
  (not an AI agent); editing `tokens.json` doesn't count. `$VAULT_NAMESPACE` is passed on.
- Its policies need `update` on `auth/token/create` and the child `update` on `auth/token/revoke-self`. Turning it on
  makes one token and revokes it, to see that both work. The command's token has the same policies as the one in
  ocluso; a batch token (`hvb.`) can't make tokens.

**JFrog.** A JFrog access token in ocluso (`JFROG_ACCESS_TOKEN`, `JF_ACCESS_TOKEN`) can give commands one that ends
after an hour, made from it for its own user. `ocluso add` offers it.

```bash
ocluso edit JFROG_ACCESS_TOKEN --short-lived --api-url https://acme.jfrog.io
```

- The tokens commands get have the user's permissions (`applied-permissions/user`, the only scope a user who isn't an
  admin may ask for), so an admin's token gives commands no admin rights. JFrog keeps no record of a token that short
  and can't revoke one; it ends after the hour. One is used again while the approval is open, as for Cloudflare.
- The token in ocluso asks for Touch ID once an hour, and goes only to the platform address it was set up with.
  Turning it on makes one token for 5 minutes, to see that JFrog allows it; an admin can forbid it or set a shorter
  maximum.

**Kubernetes.** A service account's token from a Secret never ends. Once `ocluso kube move` has it, kubectl (and the
other clients) can get one for the same account that ends after an hour instead; `kube move` and `report` say which
logins could.

```bash
ocluso edit kube-deployer --short-lived
```

- ocluso asks the cluster's TokenRequest API for it, with the token that doesn't end, which then asks for Touch ID once
  an hour in each terminal or AI agent conversation. One is used again while the approval is open.
- The account must be allowed to ask for its own tokens: `create` on `serviceaccounts/token`, for its own name. Without
  it kubectl gets nothing, and the message has the Role and RoleBinding an admin can apply. A cluster that extends
  tokens may make them last longer; kubectl asks again after the hour all the same.
- Logins with a certificate, or that are a person's (OIDC, `aws eks get-token`), aren't offered: they end already, or
  the cluster can't make tokens for them.

**GitHub and GitLab, by signing in.** In place of a token, you sign in once in the browser through an app (the device
flow: ocluso shows an address and a code). ocluso keeps what the sign-in gave, and commands get keys that end by themselves:
after 8 hours from a GitHub App, after 2 hours from GitLab. Once ocluso knows an app for the address, `ocluso add`,
`ocluso logins move` and `ocluso report` offer it for GitHub and GitLab tokens, gh's own sign-in included.

```bash
ocluso sign-in-app github Iv23abc... --name my-app                    # the GitHub App to sign in through
ocluso sign-in-app gitlab 8f3c... --host https://gitlab.example.com   # a GitLab application, on your own GitLab
ocluso edit GITHUB_TOKEN --short-lived                                # sign in; commands get keys for 8 hours
```

- **The app.** A GitHub App with *Enable Device Flow* ticked and expiring user tokens (the default), with the
  permissions your commands need. A key from it only reaches repositories where the app is installed, and only what
  both you and the app may do; an organization's owner installs or approves it. On GitLab, an application that is not
  confidential, with the rights your tokens have; GitLab 17.3 or later. No client secret is needed or kept. Changing the
  app can't be done by AI agents, and an app named by editing `tokens.json` doesn't count.
- **What ocluso keeps.** A refresh token works once: each refresh gives a new one. It stays in a file sealed with the
  key's value, and the value is behind what guarded the token: a GitHub key under ocluso's GitHub rules keeps them
  (reads go through, pushes ask), gh's own sign-in keeps Touch ID, and anything else asks for Touch ID once an hour. All
  terminals and agents use the one sign-in, one at a time, so no refresh token is used twice. Signing in, a person checks
  the account: where GitHub or GitLab says whose the token is, ocluso refuses a sign-in as anyone else.
- **After.** The old token still works at GitHub or GitLab until you delete it there. If the sign-in ends (GitHub's
  refresh token after 6 months unused, or you take back the app's access), commands get nothing and are told to sign in
  again: `ocluso edit NAME --short-lived`. `ocluso check NAME` refreshes it. `ocluso rm` forgets the sign-in; taking back
  the app's access is at the provider.
- Limits: a key from the sign-in works anywhere until it ends, with everything the app may do. GitLab gives a sign-in the
  rights of the token it replaces, as far as an application can have them. `github-app://` (your own App's installation
  tokens, for scripts and CI) works as before.

### Kubernetes

A kubeconfig often holds a token or private key that any program can read.

```bash
ocluso kube                      # which logins are in plain text
ocluso kube move                 # keep them in ocluso; kubectl, helm and k9s work as before
ocluso kube protect prod         # AI agents may not use the context "prod"
```

- `move` covers `~/.kube/config` and the files in `KUBECONFIG`. Only the login changes; the rest of
  the file stays byte for byte. In its place comes a command that kubectl runs to sign in.
- Ocluso gives the login only to a Kubernetes client that is about to talk to the cluster it
  belongs to. If a cluster gets a new address or certificate, run `ocluso kube approve`. For a
  client it doesn't know (Lens, a Terraform provider): `ocluso kube allow /path/of/program`.
- Left alone, with the reason: user name and password (kubectl can't get those from a command),
  files in git, unusual layouts, and logins that already use a command, such as EKS, GKE and
  AKS with Entra sign-in. The `tailscale-auth` user that `tailscale configure kubeconfig` writes
  has only a stand-in token (`unused`), so there is nothing to move: Tailscale signs you in.
- Other kubeconfig files in `~/.kube` that kubectl doesn't use, such as an old `config.bak`, are named
  with how many logins they hold and whether other users of the Mac can read them. Ocluso doesn't change
  them: delete an old copy, or `chmod 600` one you keep. `ocluso report` lists them too.
- **AKS without Entra sign-in:** `az aks get-credentials` writes a certificate and a token, with full rights and valid for
  years. `move` takes both. It writes them again the next time you run it, so run `move` again after that. Better, if the
  cluster is yours: turn on Entra sign-in, then turn off local accounts.
- After moving, kubectl signs in to one of those clusters to see that it works. If it can't, your file is
  put back. `--no-check` skips that.
- Test clusters on your own computer, such as kind and Docker Desktop, are one line in the plan. Those that are
  gone, whose address on this computer refuses a connection, `move` offers to take out of kubeconfig, with their
  cluster and login. It asks first, in a terminal, and keeps a copy of the file beside it. It tries no other address.
- The login is for Kubernetes clients only. `ocluso run -t`, `.env` and config files can't use it.
- `ocluso kube restore NAME` writes a login back. It asks first, in a terminal.
- `protect` watches kubectl and helm as agents usually start them, and every login ocluso keeps. An
  agent that calls kubectl by its full path with another login, such as EKS, isn't stopped. The
  real answer is a separate, limited login for agents.

**EKS:** `ocluso edit work-aws --for kubectl` links kubectl to an AWS profile key. The `aws eks
get-token` in your kubeconfig then uses it.

**Secrets and Helm values** can hold `ocluso://NAME`. In a Secret, use `stringData:`:

```bash
ocluso run --file secret.yaml -- kubectl apply -f {}
ocluso run --file values.yaml -- helm upgrade app ./chart -f {}
```

`kubectl apply` keeps a copy of what it applied in the object's annotations, and Helm keeps the
values in the cluster, so anyone who can read Secrets there can read the key.

#### Writing to a manager

In Vault and OpenBao, AWS Secrets Manager and Parameter Store, Google Secret Manager, Azure Key
Vault, Doppler and Infisical, ocluso can also write. The value goes to the manager's tool on its
standard input, never as an argument, and is read back afterwards. 1Password as a store is
[its own thing](#storing-values-in-1password); the other managers are only read.

```bash
ocluso rotate GITHUB_TOKEN                                # a key kept there: the new value is written there
ocluso backend set 'vault://secret/team'                  # new keys are kept there from now on
ocluso add STRIPE_KEY --store 'aws-sm://team/prod?region=eu-west-1'   # or just this one
ocluso migrate --to 'vault://secret/team' NPM_TOKEN       # move one that ocluso has
ocluso convert --vault 'vault://secret/team'              # find this project's keys there
```

A **place** is where several keys are kept, written like a reference without the key's name.
`ocluso sources` shows one for each:

| Manager | Place | A key called `NAME` is kept at |
|---|---|---|
| HashiCorp Vault, OpenBao | `vault://mount/folder` | `vault://mount/folder/NAME#value` |
| AWS Secrets Manager | `aws-sm://prefix?region=…&profile=…` | `aws-sm://prefix/NAME?…` |
| AWS Parameter Store | `aws-ssm://path?region=…&profile=…` | `aws-ssm://path/NAME?…`, as a SecureString |
| Google Secret Manager | `gcp-sm://project` | `gcp-sm://project/NAME`, replicated automatically |
| Azure Key Vault | `azure-kv://vault` | `azure-kv://vault/NAME`, with `_` and `.` as `-` |
| Doppler | `doppler://project/config` | `doppler://project/config/NAME` |
| Infisical | `infisical://project-id/env[/folder]` | `infisical://project-id/env[/folder]/NAME`, shared |

- **`rotate`** takes the new value as usual and asks before it writes, because everyone who reads
  that secret gets it (`--yes` skips the question; from a pipe it is required). Only what the
  reference names changes: the other fields of a Vault secret or a JSON secret stay, in their
  order. A secret that is gone is not made again. `rotate NAME --check` alone still only looks
  whether the key was replaced there; with a value from `--stdin` or `--from-env`, `--check` asks
  the provider first, and a rejected key is not written.
- **New keys.** After `backend set PLACE`, the place is the default store. `ocluso add NAME` writes
  the key there once and keeps the reference, so it is like any other key in that manager. So do
  `start`, `convert` and `mcp-keys` for the keys they take out of your files, and the app for a key
  you paste into it. Everyone who can read the place can read those keys, so choose one that is
  meant for them. What is there already is never overwritten: `add` then writes nothing and says
  so (`add NAME --from REFERENCE` uses what is there), and the other commands keep that key on this
  computer and tell you. Program logins (`logins move`), key files, keys behind Touch ID and a key
  an AI agent adds stay on this computer. `backend set keychain` stops it.
- **`migrate --to PLACE NAME…`** moves named keys there, checked, then removes the copy here
  (`--keep-old` leaves it). It never moves all keys at once. `rm` leaves the manager alone.
- **`convert --vault PLACE`** and `convert --example --vault PLACE` list what is kept there and
  match it to the project's variables by name (`STRIPE_KEY` fits a secret `stripe-key`, or a field
  `key` of a secret `stripe`). Names are listed without values where the tool can: AWS, Google,
  Azure and Doppler. For Vault fields, the one AWS secret named exactly like the place, and
  Infisical, the tool's answer includes values, which ocluso does not keep. Folders inside the
  place are not looked into. A value in `.env` is only given up if it is the one kept there.
- Only a person can do any of this; an AI agent is refused.
- **Vault:** changing a field needs KV version 2 (`vault kv patch`); on version 1 ocluso says so
  and changes nothing. A token that may update but not patch still works: `vault` then reads the
  secret and writes it back. A new secret is made with `-cas=0`, so a name that is taken, or that
  was deleted there and can still be restored, is refused. On version 1 Vault has no such check,
  and ocluso only looks first.
- **AWS:** changing one field of a JSON secret reads the secret and writes it back, so a change a
  teammate makes to another field in that same second is lost. A parameter is written by name, not
  by ARN or `name:label`, and keeps its type. A secret that is scheduled for deletion keeps its
  name until it is gone: ocluso says so and writes nothing. AWS's list of secrets can lag a few
  minutes behind a new one, so `convert --vault` may not find a secret that was made just now.
- **Google and Azure:** a reference that names a version can't be written to. Azure makes a new
  version; ocluso gives it the content type and tags of the one before, and no end date. `az`
  adds a `file-encoding` tag.
- **Infisical:** written with your own `infisical login` only. With `INFISICAL_TOKEN` set, its
  older `secrets set` would store the text after `=` as typed, so ocluso leaves that token out.
- **GitLab making the key itself** (`rotate --auto`): the new value is written there too. First the
  manager is sent the value it already has, to prove it takes a write; only then is GitLab asked.
  If the manager fails after GitLab has revoked the old key, the new one is kept on this computer,
  and running `rotate NAME --auto` again sends it without asking GitLab a second time.
- **Tried for real:** HashiCorp Vault 2.2.3, as a local dev server with KV version 2 and
  version 1 mounts, and AWS Secrets Manager and Parameter Store in a real account: reading,
  `rotate`, new keys at a place, `migrate`, `convert --vault`, names that are taken, deleted
  secrets, and for Vault tokens that may not write and a wrong mount. Google, Azure, Doppler and
  Infisical were built from each tool's documentation and tried with stand-in tools, not yet with
  real accounts. OpenBao's `bao` was not tried.

### Keys your team keeps in a secret manager

A project can say where each key is kept. The address is safe to commit:

```bash
# .env or .env.example, in the form 1Password's own `op run` uses
STRIPE_KEY="op://Engineering/Stripe/test key"
```

```toml
# or .ocluso.toml
[from]
STRIPE_KEY = "op://Engineering/Stripe/test key"
```

Every manager in `ocluso sources` works. To set a project up, one person runs
`ocluso convert --example --vault Engineering`, which finds the keys in that 1Password vault and
writes their addresses into `.env.example`. `ocluso convert --vault Engineering` does the same for
your `.env`; a value that differs from the vault's is kept. For Vault, AWS, Google Cloud, Azure,
Doppler and Infisical, give [the place](#writing-to-a-manager) instead of a vault's name:
`ocluso convert --vault 'vault://secret/team'`.

Everybody else runs `ocluso trust` once. It lists every address in full and asks, with no as the
default. Nothing is read from a manager before that.

- A key you already have under that name is used instead of the address.
- The others become entries in your ocluso that are read with your own sign-in. If the manager
  isn't installed or you are signed out, nothing is changed and it says what to do first.
- If a later commit changes an address, nothing is injected until you approve the new one, shown
  next to the old. A project can't change the key another project gets.
- An address in a vault of your own (`op://Private/…`) gets a warning and can't be approved
  with `--yes`. Addresses may not choose an account, contain variables, or number more than 50.
- `ocluso untrust` says which entries came from the project. They stay until you remove them.

### A different token in one repo

```bash
ocluso add github-client
cd ~/client-repo && ocluso use GITHUB_TOKEN=github-client
```

In that repo (and its worktrees), everything that would get `GITHUB_TOKEN` or `GH_TOKEN` gets
the client's token. The choice stays on this machine. If that token can't be used, the command
doesn't run, so your usual account never steps in. It goes by the folder you are in, so
`tofu -chdir=client-repo` from elsewhere uses your usual token. For AWS, store each account as a
profile and choose between those. `ocluso use` shows what applies; `--remove NAME` undoes it.
`ocluso use --all --json` lists the choices of every folder.

### A key for some projects only

```bash
cd ~/client-repo && ocluso add client-openai --env OPENAI_API_KEY --only .
ocluso edit client-openai --only ~/client-repo,~/client-admin --elsewhere touch-id
```

The key is given only in those folders, the folders under them and their git worktrees. There
it stands in for your usual key for the same variable, as `ocluso use` would; your usual key
stays `$OPENAI_API_KEY` everywhere else. Anywhere else the key itself is refused, also with
`ocluso run -t` and through MCP, and the refusal is logged. The command never gets another key
in its place. With `--elsewhere touch-id` it asks for Touch ID each time instead, and never for
a while; agents are refused. `--everywhere` makes it a key for every folder again. Only you can
change this, not an agent.

### Which key does each folder get?

```bash
ocluso which OPENAI_API_KEY      # per folder: the key, why, and which commands get it
```

In a folder, the first of these decides: your choice (`ocluso use`), an approved `.env` file (for
`ocluso run` and commands of `ocluso shims add`), a key kept to the folder (`--only`), the approved
`.ocluso.toml`, then your key for every project. It goes by the same code as the commands
themselves, and says what any other folder gets and where a project-only key is refused. `--json`
is for scripts. Linked config files such as `.npmrc` are not looked at.

### When a key can't be read

A command linked to a key does not start when ocluso can't get that key: the keychain gives an error, the value is
missing, you say no to Touch ID, a secret manager has signed you out, a key that ends by itself can't be made. Without its
key, the program could go on with another login it finds, such as another cloud account in an old file.

```console
$ tofu apply
ocluso: not run: tofu gets its key AWS_PROD from ocluso, which could not get it:
  cannot read AWS_PROD from macOS Keychain: not found in keychain
  Without it, tofu could go on with another login it finds.
  See what is wrong:            ocluso check AWS_PROD
  Run it without, this once:    OCLUSO_NO_INJECT=1 tofu ...
  Always run it without then:   ocluso shims optional tofu
```

The exit code is 1. The same holds for the keys of an approved `.ocluso.toml`, an approved `.env` and linked config files.
An AI agent is told to ask you, not how to go around it.

**To have it as it was before**, with a warning only:

```sh
OCLUSO_NO_INJECT=1 tofu plan      # this once, without any of ocluso's keys
ocluso shims optional make npm    # these run without a key that can't be read
ocluso shims optional --all       # every command (undo: ocluso shims required --all)
```

Agents can't change this setting, and `ocluso shims` shows it. A key chosen with `ocluso use` or `--only` for a folder
still has to be there.

**These run anyway**, with the message they had before:

- Commands that have no use for a key: `--help`, `--version`, `completion`, signing in (`aws sso login`, `vault login`), and what
  works only on this computer, where ocluso knows the program (`git status`, `tofu fmt`, `gh config`).
- Keys that ocluso decided not to give: off-limits to AI agents, refused by your rules, your company or `ocluso remote refuse`,
  paused, kept to other folders, or held where this program can't use them.
- What a project asks for and you have not approved or stored, and keys kept from package installs.

### Keys in MCP server settings

Many MCP servers are set up with a key written in a file such as `~/.cursor/mcp.json`.

```bash
ocluso mcp-keys                 # list them (Cursor, Claude Code, Claude Desktop, Windsurf, Gemini, Junie, Zed, Cline, Amp)
ocluso mcp-keys move [SERVER…]  # store the keys; quit the app first
ocluso mcp-keys pin SERVER      # write the exact version npx has now into the file
```

The file then holds a placeholder, `{{ocluso:API_KEY}}`, and the server starts through
`ocluso mcp-run`, which fills it in and becomes the server. Remote servers are only listed,
because the app sends that key itself. `mcp-run` starts only servers recorded by `move`; if you
edit one by hand, run `ocluso mcp-keys approve`. Codex's `config.toml` isn't covered by `mcp-keys`.

A server started with `npx -y @acme/mcp` runs whatever the registry has that day. `mcp-keys pin`
changes that one argument to the version in npx's cache, such as `@acme/mcp@0.6.2`. It never asks
the network, so if npx hasn't run the package here, write a version by hand. The command is then
another one, so a server that gets keys from ocluso needs `ocluso mcp-keys approve` again.

### What is connected, and what is missing?

```bash
ocluso integrations      # tools and MCP servers: added, partly added, missing
```

It lists your shell and AI tools, all of which `ocluso setup` connects. Then every MCP server:
protected, key in plain text, needs a look, or no key found, each with its fix. "Protected" means
the server starts through ocluso, you approved it, its tokens are stored, nothing else in its
entry looks like a key, and a package it downloads at start (npx, uvx, pnpm dlx, pipx run…) has an exact
version. Without one, each start runs whatever the registry has then, with your keys. Anything unclear is "needs a look". It reads the apps' own settings, Codex's
`config.toml` included, and files such as `.mcp.json` in project folders that ocluso or Claude Code
has been used in. It changes nothing.

### Where is a key used?

```bash
ocluso where [NAME…]     # folders, commands, last use, how often, and the total
```

This comes from the audit log, approved `.ocluso.toml` files, `ocluso use` and approved MCP
servers. Worktrees count as their main repository, and folders that are gone are marked. `rm` and
`rotate` also name the folders. Folders that haven't used a key for 90 days are marked too: they may
not need it any more, or run rarely. `--json` says how each use is known (`declared` by a file or a
choice, `seen` in the log), the repository's address (`github.com/owner/name`, the same on every
computer; a user name or token in the remote is left out), the key's copies elsewhere, and its id and
version: the id stays the same when the key is replaced, and the version goes up by one. A key from
an older ocluso gets its id the next time anything about the keys changes.

### The monthly review

```bash
ocluso review                       # what was left open, each with the command that tidies it
ocluso review --keep ID             # that one is fine: out of the review for 90 days
ocluso review --done                # through; the next review is a month later
```

Approvals and keys nothing used for 30 days (or never used on this Mac), approvals for folders that
are gone, Touch ID windows still open, agents that get keys in temporary folders (`/tmp`,
`/var/folders`) without asking, and connected agents with no conversation for 30 days whose MCP
servers can still get a key. Each says why in one sentence. Nothing is called unused before the log
reaches back 30 days. `--json` is what the Mac app reads; it reads names, dates and the log, never a
key. Agents may look; `--keep` and `--done` are for you.

### Before replacing a key

```bash
ocluso impact GITHUB_TOKEN          # what replacing it touches, and the steps
ocluso impact GITHUB_TOKEN --json
```

It lists the folders that use the key, its copies (which ones ocluso updates and which only you can
change), commands it goes to that never used it, and the steps for this kind of key. It is only what
ocluso saw or was told about: a program that reads the key some other way isn't in the list. `rotate`
prints one line of it first, and the app's Replace sheet shows the same.

### Replacing keys that were in plain text

```bash
ocluso replace               # what is left; in a terminal it goes through them
ocluso replace STRIPE_KEY    # one key, whether it was ever in a file or not
ocluso replace --list        # only the list (--json for scripts)
```

A key that `convert`, `cleanup`, `import --clean`, `start`, `mcp-keys move`, `keep` or `kube move` took out of a
file is still the same key. `replace` lists those that never got a new value since. For a key file, a Kubernetes login
or a key kept in another secret manager it says what to run instead. `report` and `doctor` say how many there
are, and `list --json` and `report --json` have the number as `keys_to_replace`.

For each key it shows what else holds the old one, as `impact` does: the copies ocluso sent (it updates those when
the new key is stored), the copies that are yours to change, and the folders that use it. Then:

| Provider | The new key | The old key |
|---|---|---|
| AWS | AWS makes it, for the same user, when you say yes (`iam:CreateAccessKey`, signed with the old key). Both halves are replaced together | AWS switches it off (`iam:UpdateAccessKey`). It is not deleted: the console can switch it on again, and you delete it there later |
| GitLab | GitLab replaces the token itself, as with `rotate --auto` | stops at once |
| OpenAI | With an admin key stored as `OPENAI_ADMIN_KEY`: OpenAI makes a service account in the old key's project and gives it the new key. That key belongs to the project, not to you. Without an admin key you make one on OpenAI's page | with the admin key, ocluso deletes it; without, you delete it on that page |
| GitHub | You make it: GitHub has no API that makes a personal token. The page is opened | ocluso asks, then GitHub revokes it and sends you an email |
| Stripe | You rotate it on Stripe's Dashboard, with Expiration set to Now. Stripe has no API for that | Stripe deletes it when you rotate it that way |
| npm, Slack, Vercel, Buildkite | you make it | ocluso asks, then the provider revokes it |
| any other | you make it | you end it |

- **Nothing changes without you.** Where the provider makes the key, ocluso asks `y`, `h` (you make it by hand) or
  Return to skip. Where you make it, you paste it at a hidden prompt as with `add`, and Return skips. Before ocluso
  has a provider revoke an old key, it asks again. `--no-open` doesn't open the provider's page.
- **A new key is asked about before it replaces the old one.** One that its provider rejects is not stored.
- **Old copies are checked, not assumed.** After the new key is stored, ocluso asks the provider with the old value.
  `The old key is refused now.` means a clear no for a key that the provider accepted before. `The old key still
  works. End it here: PAGE` means just that: press Return once it is ended and ocluso asks again, or type `later`.
  If it can't be checked (no check for this provider, no connection, an answer that isn't a clear no, or a key the
  provider never accepted), it says so.
- A key whose old value still worked, or wasn't checked, stays on the list. `ocluso replace --ended NAME` takes it
  off on your word: ocluso no longer has the old value to ask with.
- **The old value is held in memory for that question only.** It is never written, logged or printed.
- `ocluso replace --leave NAME` is for a key that needs no replacing, a local test key for example. It is not listed
  again until it gets a new value.
- `ocluso rotate NAME` takes a key off the list too. It checks the old value only with `--check`, and keeps no note of it.
- People only. Without a terminal it lists and asks nothing; an AI agent is refused.
- Keys in the keychain ask for nothing. A key behind Touch ID asks twice: once to read the old value, once for the
  lock of the new one.
- **Not tried with real accounts.** The requests follow each provider's documentation as read on 24 Dec 2026, and are
  tested against stand-in servers only. If AWS won't make another key for the user (it has as many as AWS allows, or
  lacks the permission), nothing changes and you make it by hand. OpenAI lists only the start and end of a key: if no
  key matches, or two look the same, ocluso says so and does nothing by itself.

### Copies in GitHub, Kubernetes and other places

Cloud agents and CI can't reach your keychain, so they need a copy of the key.

```bash
ocluso send OPENAI_API_KEY github:acme/shop              # a secret for GitHub Actions
ocluso send OPENAI_API_KEY github:acme/shop --env prod   # only for that deployment environment
ocluso send DB_PASSWORD k8s:staging/shop/shop-db         # into a Kubernetes Secret: context, namespace, name
ocluso send OPENAI_API_KEY --by-hand Cursor              # you pasted it there yourself: note it
ocluso send                                              # every copy, and which ones are old
ocluso send OPENAI_API_KEY                               # bring old copies up to date
```

- GitHub's own tool, [`gh`](https://cli.github.com), encrypts the key and sends it. The key goes to `gh` through a
  pipe. It signs in with your `gh` login, or with the key you linked to `gh`.
- Ocluso shows the repository and asks before the first time. A secret that is already there is only replaced if you say so.
- `ocluso rotate` then replaces the copy on GitHub too (`--no-send` doesn't). If somebody changed or deleted it there
  meanwhile, ocluso leaves it alone and tells you.
- **Kubernetes:** kubectl sends the key with your own login. It gets it through a pipe, and nothing of it stays in an
  annotation, as with `kubectl apply`. A missing Secret is created, and other values in it stay. `--as` is the key inside
  the Secret, and `--dry-run` only shows what would happen. In the app: a key's menu, **Send to Kubernetes**.
  - The copy is tied to the cluster's address. If the context later stands for another cluster, the key isn't sent.
  - Secrets that Argo CD, Flux, Helm, External Secrets or Sealed Secrets manage are left alone, and so are clusters whose
    certificate isn't checked. Change those where they are managed.
  - You need the rights to get, create and patch Secrets there. Whoever may read Secrets or start pods in that namespace can
    read the key. Pods that have it as a variable see a new one after a restart.
- More places: [Vercel, Cloudflare, GitLab and others](#vercel-cloudflare-gitlab-and-others).
- Ocluso can't see or change a copy noted with `--by-hand`. It reminds you after you replace the key.
- A copy is out of ocluso's hands: code in a workflow can read it, and the activity log doesn't see it being used. Give each
  place its own key with as few rights as possible.
- `hacked`, `where` and `rm` name the copies. `--forget PLACE` stops tracking one; delete it there yourself.

#### Vercel, Cloudflare, GitLab and others

```bash
ocluso send STRIPE_API_KEY vercel:acme/shop                 # production; or --env preview, --env development
ocluso send STRIPE_API_KEY gitlab:acme/shop --env staging   # a masked CI/CD variable
```

| Place | Token that signs in | The new value counts | Noticed if somebody else changed it |
|---|---|---|---|
| `vercel:TEAM/PROJECT` | `VERCEL_TOKEN` | from your next deployment | yes |
| `cloudflare:WORKER` or `cloudflare:ACCOUNT_ID/WORKER` | `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) | **at once: Cloudflare deploys the Worker again** | only as long as the Worker has no newer version. After that ocluso asks |
| `gitlab:GROUP/PROJECT`, `gitlab:HOST/GROUP/PROJECT` | `GITLAB_TOKEN` (`api` scope, Maintainer) | for jobs that start from then on | yes, by a fingerprint of the value. Not for hidden variables and short keys: then it asks |
| `netlify:SITE` | `NETLIFY_AUTH_TOKEN` | from your next build and deploy | yes |
| `fly:APP` | `FLY_API_TOKEN` (a deploy token) | from your next deploy, or `fly secrets deploy` | yes |
| `railway:PROJECT_ID/SERVICE` | `RAILWAY_API_TOKEN` (account or workspace) | from your next deployment | yes |
| `supabase:PROJECT_REF` (Edge Functions) | `SUPABASE_ACCESS_TOKEN` | **at once** | yes |

- Ocluso signs in with a token you keep in ocluso, not with the login of the vendor's tool. Several fit? Say which: `--login NAME`.
  It goes only to that vendor over HTTPS, and redirects are not followed. For your own GitLab server, the address belongs
  to the token: `ocluso add GITLAB_WORK --provider gitlab --api-url https://gitlab.acme.com`.
- Where ocluso asks because it can't tell who changed a copy, a `rotate` without a terminal leaves that copy alone and tells you.
- After you replace a key, wait with cancelling the old one until the places that need a deployment have had it.
- Vercel and Netlify get it as a secret that isn't shown again. If there already is a readable variable with that name,
  ocluso leaves it alone. At Railway, people with access to the environment can see it until you choose **Seal** there. At
  GitLab, maintainers can see it.
- GitLab variables are masked in job logs and only for protected branches; `--all-branches` is for a new one that every
  branch may use. Keys GitLab can't mask (under 8 characters, or with spaces) are not sent.

### A new computer

```bash
ocluso move --save              # old computer: writes ocluso-keys.json
ocluso move ocluso-keys.json    # new computer: shows what it will do, asks first
```

The file has names and settings, never a key. Anything in it that could change where a key goes is shown with CHECK
before you say yes. Keys kept in 1Password or another secret manager, and AWS profiles, work
again once you are signed in there. For the rest, ocluso asks you to paste a new key. Run it again to continue
later. To take the same keys along, run `ocluso migrate --to 1password` before you save the list. Your own check
commands, project approvals and Kubernetes logins don't come along; ocluso says what to do about them.

### Has an AI agent already seen a key?

```bash
ocluso seen
```

Claude Code, Codex, Cursor and Gemini CLI save their conversations on your machine. This
searches them for your stored keys, without showing any, and says which agent saw which key and
when. A key found there was most likely sent to the AI provider too, so replace it. "Not found"
is no proof: deleted conversations, other machines and scrambled values can't be checked. The
audit log also notes when a key was hidden from a command's output.

### What holds a key right now?

```bash
ocluso running            # programs and Docker containers, and the fix for each
ocluso running --json
```

It lists your programs that were started with a variable named like a key you keep in ocluso, or plainly a
secret (`…_TOKEN`, `…_API_KEY`, `…PASSWORD`), and that ocluso didn't give them. ocluso marks what it starts
with `OCLUSO_ACTIVE`, but anyone can copy that, so a program counts as ocluso's only if the log shows a live
ocluso process above it handing out those keys before the program started. A program with the mark that
the log doesn't back up is listed apart: "says it came from ocluso, but the log doesn't show it". Find out
what started it. Variables named like a key that ocluso doesn't keep are listed too, but not counted: they
are often an app's own login for its helpers.

**Started without ocluso.** A program whose environment has the text `ocluso://…` where a key should be
is listed apart, with the command that starts it again through ocluso. Something read a converted `.env` and
started it: an IDE's `envFile`, direnv, or `source .env`. It holds no key, so it is not counted with the
others; `--json` has the number as `started_without_ocluso`. A program that read `.env` by itself, as dotenv
does, can't be seen this way.

If `docker` is installed and answers within a few seconds, containers come too, running and stopped. A stopped
one keeps the key in its settings until `docker rm`. Docker gives ocluso only the names of the variables. Whether
ocluso started a container is a guess from the log, which doesn't name containers. A `.env` in a program's
folder, or in the folder `docker compose` ran in, is counted with `ocluso convert --dry-run` as the fix.
`ocluso report` shows the number, and so does `report --summary` for a company.

It changes nothing and never reads a key, so AI agents may run it too. Not seen: keys a program read from a
file, keys a terminal exported after it started (open terminals are listed as "may still have"), other users'
programs, macOS's own programs (such as `/bin/zsh` or `/bin/sleep`), and containers while Docker isn't
running.

### Is everything working?

```bash
ocluso doctor
```

It checks your PATH, the linked commands, setup, the keychain, expired keys, plain copies of a key in
this terminal and leftovers, and gives the fix to type for each problem. It is offline, changes
nothing and never triggers a Touch ID prompt. Exit code 0, 1 or 2 for ok, warning or failure; `--json` for scripts.

### Is it still the same program?

A key is linked to a name such as `gh`, and your PATH decides which program that is. When you link the
key, ocluso remembers every copy you have, by its place and checksum. A program it doesn't know
asks for Touch ID once (in the terminal where there is none) and shows where it is and where the old one
was. In a temporary folder or the current repository it gets no key; to use a project's own tool,
run `ocluso programs allow terraform ./bin/terraform`.

You are not asked about updates by Homebrew or a version manager, new versions signed by the same
developer, scripts you edit, or programs only an administrator can change. `ocluso programs` lists what
is known. `ocluso run -t KEY -- PROGRAM` isn't checked, since you name both.

### Version managers: tfenv, asdf, mise, nvm

`ocluso edit NAME --for terraform` puts a small `terraform` in `~/.config/ocluso/shims`. The
line `ocluso setup` adds to your shell file puts that folder at the front of PATH. The shim adds the
key, then runs the next `terraform` on PATH, so a version manager behind it still picks the
version for each folder.

- **tfenv, asdf, nvm, pyenv and other version managers with shims of their own work as they
  are.** Ocluso's folder comes first, theirs next.
- **A "system" version doesn't loop.** asdf and mise then look past their own folder and find
  Ocluso's shim again; the shim sends the command on to the next one on PATH, not back to them.
- **`mise activate` puts the version's own folder first**, and so can anything else that
  rearranges PATH at every prompt. The command then runs without its key; nothing breaks.
  `ocluso doctor` names the folder that comes first. Use mise's shims instead
  (`mise activate --shims`), which stay where your shell file puts them, or run it as
  `ocluso run -- terraform`.
- `which terraform` shows Ocluso's shim. `ocluso shims list` shows which commands have one.

These cases are tested with stand-ins for tfenv, asdf and mise (`e2e/versionmgr_test.go`).

### Without shims in your terminal

If you'd rather nothing changed PATH in your terminal:

- Where `ocluso setup` asks `Apply?`, answer `a`: "yes, but leave my terminal as it is". Or run
  `ocluso setup --agents-only`. Your AI tools are connected and your shell file is not changed.
- Ocluso keeps to it. A later `ocluso setup` doesn't add your terminal, and `ocluso doctor` and
  `ocluso integrations` say "left out", not "missing". `ocluso setup --only shell` connects it after
  all, and `ocluso teardown --only shell` takes a connected terminal out and remembers that too.
- **Claude Code** puts Ocluso's shims first by itself at the start of a session, so `gh` and `tofu`
  get their keys there as before. **Every other AI tool** (Codex, Cursor, Gemini CLI and the rest)
  finds the shims through your shell file. Without it, a command they run gets its key with
  `ocluso run -- COMMAND` or through Ocluso's MCP tool.
- The hooks that stop a command which would read a key are in each tool's own settings, so they
  work either way. The `security` and `secret-tool` wrappers that back them up are in the shell
  file, so they are not there.
- In your terminal, start what needs a key with `ocluso run -t NAME -- COMMAND`, or declare
  the keys once in the repository's `.ocluso.toml` and use `ocluso run -- COMMAND`.
- Plain `ocluso`, the first-run command, offers the same answer at its `Go ahead?`, and
  `ocluso start --agents-only` gives it without asking. It still moves the keys it found out of
  your shell files, so there the answer reads "yes, but leave ocluso out of my terminal": your
  terminal no longer gets those keys by itself, and it tells you so.
- `ocluso shims rm COMMAND` removes one shim. `ocluso convert --no-shim` doesn't add one.

### Stop a key from being committed

```bash
ocluso commit-check --install    # in a repository: check every commit (undo: --remove)
ocluso commit-check              # check what is staged now
```

The check looks at the lines a commit would add, for your stored keys (also base64 and URL-encoded)
and for the key formats of about 35 services, such as GitHub, OpenAI, AWS and Stripe, and
[your own](#your-companys-and-your-own-key-formats). It prints the file, the line and the key's name, never the value.
It also decodes what a key can be wrapped in: a private key in base64 (kubeconfig's `client-key-data`), a
Kubernetes service account token, and the values under a Kubernetes Secret's `data:` when the Secret is added
with them (not certificates, user names, addresses without a password or placeholders).

In shell scripts, Makefiles, Dockerfiles, justfiles, `package.json` and CI settings (GitHub Actions, GitLab CI, CircleCI,
Buildkite, Jenkins and a few more), it also looks for passwords that a command names: `PGPASSWORD=…`, `sshpass -p`,
`mysql -p…`, `docker login -p`, `--password=…`, an `Authorization:` header, `curl -u user:…` and a password in an address.
In CI settings it also reads `NAME: value` under `variables:`, `env:` and `with:` when the name says password, token or key
and the value looks generated (16 characters or more, letters and digits): CI often starts a throwaway database with
`POSTGRES_PASSWORD: postgres`, and that is left alone. Notes, docs and
files in test folders are left out, because their commands are examples. So are variables such as `$PGPASSWORD`.
These passwords are possible keys: they warn and don't stop the commit.

- Your own pre-commit hook keeps working, and `--remove` restores it byte for byte. Hooks run by
  husky, the pre-commit framework or lefthook, and hooks that aren't shell scripts, are left alone:
  you get the lines to add.
- Obvious placeholders are skipped. If a line only looks like a key, put `ocluso:allow` in a comment on it.
- Only a key Ocluso is sure of stops the commit: a stored key's value, a key format, a private key. A
  possible key, such as a password typed into a command, is printed as a warning and the commit goes
  ahead; `ocluso:allow` on the line quiets it. `--json` lists those under `possible`, apart from `hits`.
- Each key comes with a fix (`fix`, and `fix_command` in `--json`) that keeps it in ocluso. Names and paths only,
  never a value, and nothing is changed until you say yes:
  - in an env or config file that `ocluso convert` can change, `ocluso convert FILE` stores the key and leaves a
    placeholder in its place: the program's own `${VAR}` in a linked file, `ocluso://NAME` elsewhere;
  - in CI settings (GitHub Actions, GitLab CI, CircleCI and others), the CI's own variable and where to set it,
    such as `${{ secrets.NAME }}` and `gh secret set NAME` (which asks for Touch ID when gh's key is protected: it
    changes the repository's secrets). A CI server runs without ocluso, so the CI keeps the key;
    `ocluso add NAME` keeps a copy here too if you want one;
  - a password in a command, such as `docker login -p` or `PGPASSWORD=`: `ocluso add NAME`, then the stdin or
    environment form (`--password-stdin`, `sshpass -e`), run with `ocluso run -t NAME`.

  A git hook has no terminal, so the fix is printed. Run `ocluso commit-check` yourself in a terminal and it offers
  to run convert for you; convert shows the change and asks again before it writes.
- Keys in 1Password are not compared, because each commit would ask for Touch ID. Neither are short or ordinary values.
- If ocluso is deleted or can't run, commits go through. So do `git commit --no-verify` and programs that
  skip hooks, so this catches accidents, not intent.

### Your company's and your own key formats

Keys of your own services, such as a deploy token that starts with `acme_dep_`, can be added to the
formats ocluso knows. A key in one of them counts like a GitHub token: commit-check stops it, report and
cleanup find it in files, `.env` values in it can be moved, and it is masked in ocluso's log and in what goes
to an AI provider through a stand-in. ocluso doesn't mask keys it doesn't store in other programs' output,
whatever their format.

Add them to `~/.config/ocluso/rules.toml` as `[[format]]`. A company puts the same in its policy file
([docs/COMPANIES.md](docs/COMPANIES.md#its-own-key-formats)), and you can't remove or replace those.

```toml
[[format]]
id          = "acme-deploy"
description = "Acme deploy token"            # shown in findings
regex       = '''acme_dep_[A-Za-z0-9]{32}'''
keywords    = ["acme_dep_"]                  # optional: the line must hold one, in any case
entropy     = 3.5                            # optional: the key must be more random than this
secretGroup = 1                              # optional: the regex group that is the key
```

The names are those of a Gitleaks rule, so one can be copied from a `.gitleaks.toml`; rename `[[rules]]`
to `[[format]]` and leave out `path` and allowlists, which ocluso doesn't use. The regex is Go's (RE2).

- Every key must start with fixed text of at least 3 characters: the start of the regex, or `prefix = "acme"`
  when the regex starts looser. A pattern without one would find keys everywhere, and isn't used.
- Like ocluso's own formats, a match with a word such as `example` after that text, or little variety, is taken
  for a placeholder. If your test keys say `test`, keep that in the fixed text: `acme_test_`.
- Formats only add to what ocluso looks for, so they count without `ocluso rules apply`.

```bash
ocluso formats                          # each one, where it comes from, and what is wrong with it
ocluso formats test config/ fixtures/   # where they find keys: file, line and format, never the key
ocluso formats test . --all             # the formats ocluso knows, too
```

### Help, Tab and scripts

`ocluso help` fits one screen, `ocluso help all` lists every command, and `ocluso help COMMAND` (or `COMMAND --help`)
shows its options with examples. There is a manual page too: `man ocluso`.

`ocluso setup` switches on Tab completion for commands, options, key names and folders in zsh, bash and fish. After
`ocluso run --`, Tab completes the command you are running, as usual. Opening a terminal starts nothing extra. Without
`setup`: `eval "$(ocluso completion zsh)"` after `compinit`, or the same with `bash`.

Colour appears only in a terminal. `NO_COLOR` or `--no-color` turns it off, and a narrow window gets lines instead of a
table. For scripts: `--json`, `list --quiet` (names only), and the [exit codes](#cron) in `ocluso help exit-codes`.

### Old keys

When you rotate a key, ocluso keeps a fingerprint of the old one, never the value. If the old
key turns up again, in a shell file, an import, an MCP setting or your own paste, it is
recognised: "that is an old value of GITHUB_TOKEN, replaced on 3 Nov". Add `--force` to store it anyway. `rotate --check` also
tells you if the old key still works and needs revoking, and [`replace`](#replacing-keys-that-were-in-plain-text)
keeps asking until it doesn't.

### Env var mapping: which secret becomes which variable

A secret's name and the variable it's injected as are independent:

```bash
ocluso add github-work --env GITHUB_TOKEN --for tofu,gh   # secret "github-work" -> $GITHUB_TOKEN
ocluso map github-work GH_TOKEN --for gh                  # ...and $GH_TOKEN, only when gh runs
ocluso map                                                # SECRET  ENV VAR  WHEN
ocluso run -e MY_API_TOKEN=github-work -- ./script.sh     # one-off mapping for this run
ocluso unmap github-work GH_TOKEN --for gh
```

You can also set everything at once with `add`/`edit --env A,B --command-env gh=GH_TOKEN,glab=GITLAB_TOKEN`,
or per repo with the `[env]` table in `.ocluso.toml`. Two secrets can't claim the same
variable for the same command (`ocluso` refuses), every mapped name is masked and guarded
like the primary one, and agents can't change mappings.

### Storing values in 1Password

With the [1Password CLI](https://developer.1password.com/docs/cli/) (`brew install
1password-cli`, version 2.23 or later), ocluso can keep values in 1Password instead of the
Keychain. First, in the 1Password app, enable **Settings → Developer → Integrate with
1Password CLI**. Then:

```bash
ocluso backend set 1password                   # new tokens go to 1Password (--vault NAME: not the default vault)
ocluso migrate --to 1password                  # move existing tokens (copies, verifies, then removes the Keychain copy)
ocluso backend                                 # where each token lives
```

- Each token becomes an **API Credential** item titled `ocluso.<NAME>`, tagged
  `ocluso`, with the value in its concealed `credential` field. Values go to `op` on
  stdin and never appear in argv.
- Reads go through the 1Password app, so they are gated by Touch ID or your password,
  *including reads an agent triggers by running `tofu plan`*. Approvals are cached per
  1Password's session settings.
- `rm` archives the item, so it's recoverable from 1Password's Archive. `rotate` edits the
  same item, keeping 1Password's item history.
- Your organisation's 1Password policies, sharing and activity reporting apply. In CI, set
  `OP_SERVICE_ACCOUNT_TOKEN` and a vault.
- You can mix stores per token (`ocluso add NAME --store 1password`) and move back with
  `ocluso migrate --to keychain`. The guard also refuses agents `op read`, `op inject`,
  `op document get`, `op run --no-masking`, and `op item get` with `--reveal`, `--fields`,
  `--otp` or `--format`. `op item create`, `edit` and `move` are refused with `--reveal`
  or `--format` too: as JSON, all four print values even without `--reveal`. Without those
  flags they still work, and so does `op item list --format json`.

### Keys that ask for Touch ID

For the keys that could really hurt (production, billing), on a Mac:

```sh
ocluso edit PROD_KEY --touch-id     # or: ocluso add PROD_KEY --touch-id
```

From then on Ocluso asks for Touch ID or your password **every time** the key is used. Its window says who
asks, for which command and in which folder, and lets you choose: just this once, or for 15 minutes to 8 hours. The value is encrypted with a key inside the Mac's
Secure Enclave, so a script that reads your keychain gets only scrambled text. Ocluso removes the
old copy only after you have opened the new lock once.

- **Read the prompt.** Once you approve, that command has the key and can leak it. Say no to
  anything you didn't expect. After a no, agents can't ask again for 2 minutes.
- Over SSH (ocluso goes by the programs behind the command, see [below](#keys-used-over-ssh)), with the screen locked, or after 10 minutes without anyone at the Mac, it is refused at once.
- **It stays on this Mac.** If the Mac is lost, erased or gets a new logic board, or its password is
  reset without the old one, make a new key at the provider. `--keep-in 1password` keeps a spare;
  on the new Mac, `ocluso edit PROD_KEY --touch-id` brings it back.
- `--no-touch-id` turns it off. `seen`, `commit-check`, `cleanup` and "check all" leave these keys alone.
- To try it with a made-up key, from a copy of the repository: `touchid/try.sh`

### Standard keys are encrypted (Mac, signed ocluso)

A key at Standard is an item in your login keychain. Without more, any program running as you can read it with
`security find-generic-password -w`, and macOS neither asks nor logs it. So the signed ocluso (the app's, or Homebrew's)
keeps the item **encrypted** with a secret that macOS gives only to ocluso's own helper. A direct read gets bytes
that are of no use (they start with `ocluso-enc-1:`). A program that wants the key has to ask ocluso, through a shim or
`ocluso run`: that use is in the log and under your rules and agent settings. A seatbelt, not a wall.

- **Nothing to do, and no question.** Keys are encrypted when they are stored, and older ones the next time they are
  used. Each use costs one start of the helper, about 15 ms. Touch ID is never asked for this.
- **Only while every ocluso on this Mac can open them.** An older or unsigned copy (built from source, or an older
  Homebrew one) couldn't, so while one is there keys stay plain. `ocluso doctor` names the copy in the way.
- **Linux, the CLI built from source, and keys in 1Password** stay as they are. So do [decoy keys](#decoy-keys), on purpose:
  one that is stolen and used still trips.
- A copy that can't open an encrypted key says so, runs nothing, and the key stays: use the signed ocluso.
- **Before an uninstall, or going back to an older version**, store them plain again:

  ```sh
  ocluso migrate --to keychain --plain        # every key in the keychain plain, and none encrypted from now on
  ocluso migrate --to keychain --encrypted    # back on
  ```

What it doesn't stop: a program running as you that asks ocluso for the key (it can; it is logged); a program macOS lets
read the helper's item (**never allow another program** for `ocluso-touch-id-helper` in macOS's dialog); someone with a copy of the keychain
file and your login password, who can open every item in it, the helper's secret too; and reads made before a key was
encrypted: replace a key you think was read. Details: [THREAT_MODEL.md](docs/THREAT_MODEL.md).

### Touch ID once an hour

Being asked at every command gets old. Choose a time in the window instead of "Just this once", and the same
terminal or AI agent conversation can go on using that key until the time is up. After that it asks again.

To make it a setting, for a project or for one key:

```sh
ocluso lock ~/client-repo --every 1h            # every key used in this folder (undo: --off)
ocluso edit PROD_KEY --touch-id --every 15m     # one key, wherever it is used (undo: --every 0)
ocluso lock                                     # close everything that is open, now
ocluso lock --session ID                        # close only one AI agent conversation's windows
ocluso lock --list                              # what asks, and what is open
```

- **Who:** an approval covers only whoever asked: one terminal, or one AI agent conversation. Claude Code's approval doesn't
  let Codex or your other terminal in. Where there is neither, as in a script started by an app, it covers the program that
  started the command, so it may ask more often.
- **How long:** 1 hour unless you say otherwise, 1 minute to 12 hours. In the window you can choose less than the setting, not more. It ends early when the screen locks, when the Mac sleeps,
  with `ocluso lock`, and when the AI agent conversation it belongs to ends, where ocluso can tell: Claude Code says so (after
  `ocluso setup`), and any agent's conversations end when the agent quits. One prompt opens all the keys a command needs.
- **In a folder,** every key used there asks, also those in the plain macOS Keychain. For those it is a question, not
  encryption: a program that reads the keychain itself isn't stopped. Touch ID keys stay encrypted until you approve.
- The choice stays on this Mac. A repository can't turn it off, and AI agents can't choose folders; anyone can close what is open.
- **While a window is open,** a small ocluso process keeps the opened keys in memory, and a program running as you that
  passes for that terminal or agent can get them. For keys that should never be open without a question, keep asking at every use.

### Keys used over SSH

Someone who gets into your Mac over SSH can run `gh` there as you. ocluso looks at the programs that led to each
command: one typed in an SSH session counts as over SSH, and so does one in mosh, or in a tmux or screen session that
has a client attached over SSH. `SSH_CONNECTION` alone counts too, but unsetting it doesn't make a command local.

```sh
ocluso remote                       # what each key gets over SSH, and how this terminal came in
ocluso edit GITHUB_TOKEN --remote   # your own ssh: no alert for this key (at the Mac, Touch ID once)
ocluso edit PROD_DB --no-remote     # refused over SSH
ocluso remote refuse                # refused over SSH: every key without a mark of its own
```

- **Touch ID keys** are refused there, before anything asks: nobody can answer over SSH.
- **Every other key** is handed out, with an alert: "GITHUB_TOKEN was used in an SSH session from 192.0.2.7". At
  most one a day for each key and address, so your own `ssh mac` doesn't flood you. The log says it too
  (`"remote": "ssh from 192.0.2.7"`). The address is what `SSH_CONNECTION` said, which a program can change.
- **Your own remote work** (`ssh mac`, Claude Code over SSH) keeps working, and only alerts until you answer once,
  in a terminal at the Mac: `ocluso edit NAME --remote`, with Touch ID where the Mac has it. From an SSH session that
  is refused, and so is `ocluso remote alert`: someone there would just do it. `--no-remote` and `remote refuse`
  work from anywhere. `--remote=default` follows the setting again.
- **SSH keys** in ocluso's SSH agent are treated the same: an `ssh` or `git push` typed in an SSH session signs with
  an alert, or is refused.
- **What isn't seen.** A program started over SSH that cuts itself loose (it outlives the session without its SSH
  variables, or installs a launchd job), or that asks a desktop app to run something for it (`open -a Terminal`,
  `osascript`), or that types into a tmux you opened at the Mac (`tmux send-keys`) without staying attached, counts
  as at the Mac. So does Screen Sharing: it is the Mac's own screen. In a tmux shared by the Mac
  and an SSH client, ocluso can't tell which one typed, so one client over SSH is enough. With `ssh -A` from the Mac
  to a server, what that server asks the agent for comes through your own `ssh`, and looks like it. And someone in
  an SSH session as you can change ocluso's files, or read your keychain without ocluso where macOS lets them: a
  seatbelt, not a wall.
- **The keychain over SSH** (read, not tried). Apple says an SSH session can't show anything to the user, so whatever
  would ask fails there with "User interaction is not allowed": a locked keychain, a program an item doesn't know,
  Touch ID ([forum thread 97091](https://developer.apple.com/forums/thread/97091),
  [TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)), and that logging in over
  SSH doesn't unlock the keychain ([thread 712005](https://developer.apple.com/forums/thread/712005)). Apple doesn't
  say whether a login keychain that is unlocked at the Mac can be read from an SSH session as you without a
  question. Assume it can: that is what the alert is for.

### Rules: what a key may do

A command either gets a key or it doesn't. Rules go further: `gh pr list` goes through, `gh secret set` asks for
Touch ID, an AI agent may read but not push.

GitHub keys that can push have rules of ocluso's own until yours name them ([see above](#production-and-admin-keys-and-github-keys-that-can-push)).
Watch mode is about your rules: it doesn't switch those off.

```sh
ocluso rules init                                  # writes ~/.config/ocluso/rules.toml, in watch mode
ocluso rules test -- gh secret set DEPLOY_KEY      # what would happen, and which rule says so
ocluso rules test --agent claude-code -- git push origin main
ocluso rules apply                                 # shows the changes, signs them with Touch ID
ocluso rules report                                # how often the rules would have asked
ocluso rules test --replay 7d                      # what rules.toml would have done with last week's log
ocluso rules test --replay 7d --file draft.toml    # the same for a draft, or one [[rule]] (--file - reads it)
```

A replay only reads. It sorts every use the log kept again and decides it by the rules given, as if they were in
force and you had said yes to every Touch ID: what would have been refused, asked, paused or told you, grouped and
counted (`--json` for the app). Rates and Touch ID windows count per conversation or terminal, as they do when a
key is used. The log doesn't say whether anyone was at the Mac, so rules for `nobody` don't count in a replay.

```toml
watch = true                     # record what would happen, change nothing

[key.GITHUB_TOKEN]               # or [provider.github], or a name with *
read    = "allow"                # gh pr list, git fetch
write   = "touch-id 15m"         # gh pr create, git push
admin   = "touch-id each"        # gh secret set, gh release create, git push --force, deletes
unknown = "touch-id each"        # what ocluso can't sort

[key.GITHUB_TOKEN.agents]        # stricter for AI agents
write = "deny"

[key.GITHUB_TOKEN.agents.codex]  # stricter still for one of them
read = "touch-id 15m"

[key.GITHUB_TOKEN.ssh]           # stricter over SSH
read = "touch-id each"

[key.GITHUB_TOKEN.nobody]        # stricter for cron, launchd and scripts with nobody at the Mac
write = "deny"

[[key.GITHUB_TOKEN.rule]]        # your own
command = "gh release *"
do      = "deny"
```

- **Watch first.** With `watch = true` every use of a key that has rules is decided, and the decision only goes to
  the log (`ocluso log --event rules`). `rules report` says how many prompts a day the rules would cost, before anyone
  feels them, and `rules suggest` drafts rules from what your keys were used for in the last 30 days.
- **Then act.** With `watch = false` (and `rules apply`): `deny` refuses and names the rule, `touch-id each` asks in
  ocluso's Touch ID window every time, `touch-id 15m` asks once and then holds for that terminal or agent
  conversation, that key and that class (approving a write doesn't open admin), and `notify` lets it through with an
  alert. A refusal is logged and, for agents, raises a "refused" alert. A rules file that can't be read stops the keys
  it might cover until it is fixed.
- **At set times, and how often.** `[[rule]]` tables add conditions: `keys`, `class`, `command`, `who`, `folder`,
  `when` and `rate`.

  ```toml
  [[rule]]                      # agents never touch the live payment key at weekends
  keys = ["STRIPE_LIVE_KEY"]
  who = "agents"
  when = "weekends"             # or "Mon-Fri 08:00-19:00", "outside …", "2026-12-22..2027-01-04", or a list
  decision = "deny"

  [[rule]]                      # an agent that clones many repos at once
  who = "agents"
  action = "clone"              # git clone, gh repo clone, fetch and pull
  rate = "5 repos / 10m"        # or "30 uses / 1h"; per conversation, per terminal for you
  decision = "deny"
  then = "pause"                # also pause that conversation's keys until you resume it
  ```

  Times are in the Mac's own time zone, read from the system and never from `TZ`, so a command run with another zone
  is refused all the same (a rule may name one: `tz = "Europe/London"`). The refusal says when the key opens again.
  There is no way round a closed period but changing the rule. A window that would last past the start of one ends
  there. ocluso logs a jump of the clock of more than two minutes, and a change of the system's time zone.
- **One agent.** `who = "codex"`, or a `[key.NAME.agents.codex]` table, holds for that agent on top of what holds for
  all of them. Names are those in `ocluso log` (`claude-code`, `codex`, `cursor`, `gemini-cli`…; `mcp:NAME` for a
  program that only gives its name over MCP), and one ocluso doesn't know is an error, not a rule that never holds.
  The strictest rule wins, so a rule can't let one agent do more than `agents` allows: to stop all but one, write a
  rule for each of the others. Agents mostly say who they are themselves, so this keeps well-behaved agents apart; for
  a limit that matters, use `agents`.
- **Nobody at the Mac.** `who = "nobody"`, or a `[key.NAME.nobody]` table, holds for commands that no person's window
  is behind: started by launchd or cron, or by a script cut loose from its terminal. ocluso looks at the programs that
  led to the command, and counts a person if one of them has a terminal, is an app with windows, or is an SSH session
  (that is `ssh`). An agent run from cron is both an agent and nobody. Its limits: it says how the command started,
  not whether you are looking, so a terminal you left open, a tmux session, or an app doing something on its own (also
  at login) counts as you, and a locked screen or an idle Mac changes nothing. A program can open a terminal for
  itself to pass for you. A program ocluso can't see through counts as nobody. A rule here may still ask for Touch
  ID: the question shows on the Mac's screen, and is refused if nobody answers.
- **Off without deleting.** `enabled = false` in a `[[rule]]`, or in any table under a key, turns it off: it stays in
  the file and counts for nothing. A table's switch turns off the tables under it too: `[key.NAME]` everything for
  that key, `[key.NAME.agents]` also the ones for one agent. `rules explain` and
  `rules report` say what is off. Turning a rule off is less strict, so it holds until you sign the change with
  `rules apply`, which names the rules it turns off; turning one on again counts at once.
- **As data.** `ocluso rules --json` lists every rule and table in the file's order, with its conditions, its
  decision, whether it is on, and its place in the file (the lines of its header, its last setting and its `enabled`).
  `state` says how the file stands: `unsigned`, `signed`, `changed` (counts only where stricter), `missing`, `broken`,
  `unchecked` or `none`.
- **A conversation keeps to its project.** An AI agent's conversation belongs to the repository it started in (a git
  worktree counts as its repository). Keys tied to another project (`--only`, a trusted `.ocluso.toml`,
  `ocluso use`) ask for Touch ID there: once, or for that conversation for an hour. `project = "refuse"` refuses
  instead, `project = "off"` lets keys follow the folder. A conversation that started outside any project gets no
  project's keys. People at the keyboard are never held to a project. Honest limit: the conversation's id is what
  the agent says. The log records, for every use by an agent, the project its conversation started in and, when it
  differs, the project of the folder (`project`, `in_project` in `ocluso log --json`).
- **aws and kubectl.** Their commands are sorted too, so a rule can say "agents may read but not change":
  `who = "agents"`, `class = ["write", "admin"]`, `decision = "deny"`. For aws: `describe-`, `list-`, `get-` and
  `aws s3 ls` or a copy from S3 read; `create-`, `put-`, `update-`, `start-`, `invoke` and a copy to S3 write; admin is
  what reads or makes a credential (`get-secret-value`, a parameter `--with-decryption`, `sts assume-role`,
  `ecr get-login-password`), changes who may do what (`iam`, `kms`, `organizations`, policies, ACLs, opening a security
  group), runs commands on machines (`ssm send-command`, `start-session`, `ecs execute-command`) or deletes. For
  kubectl: `get`, `describe`, `logs`, `top`, `diff`, `auth can-i` read; `apply`, `create`, `patch`, `scale`,
  `rollout`, `label` write; `delete`, `drain`, `exec`, `cp`, `port-forward`, `proxy`, `attach`, `debug`, `get secret`,
  changes to secrets and RBAC, `create token` and certificate approvals are admin. `--dry-run` reads. An operation or
  plugin ocluso doesn't know is unknown. What a file given to `kubectl apply -f` holds isn't read: it is a write, even
  when it changes RBAC. ocluso's own rules for GitHub keys have the same for an AWS key or a Kubernetes login, off
  until you ask for them key by key: `ocluso edit NAME --ask-to-change` (reads pass, a change asks once an hour, admin
  every time; off: `--no-ask-to-change`).
- **Reading a key or a secret.** `action = "read-secret"` covers `gh auth token`, `aws secretsmanager
  get-secret-value`, `aws ssm get-parameter --with-decryption`, `kubectl get secret`, `op read`, `vault read`,
  `security … -w`. With `who = "agents"`: `decision = "deny"` blocks and tells you, `"notify"` only tells you. The
  guard always refuses an agent's attempts to print a key (`echo $KEY`, `printenv`, `security -w`…) and alerts you;
  `decision = "allow"` on this rule turns those alerts off, and counts only once it is signed.
- **Rules an agent drafts.** Ask your agent in words ("no GITHUB_TOKEN for agents at weekends"); it proposes with
  `ocluso rules propose` (a `[[rule]]` on standard input) or the MCP tool `propose_rule`, and never edits the file.
  ocluso writes the rule again in its own form and words. A rule that holds only for AI agents and names keys or a
  folder is added at once, tagged as added by an agent, with an alert and `ocluso rules undo ID` (no Touch ID: it
  only goes back to what you signed). Anything else (a rule that would hold for you too, over every key, or changing
  or removing a rule) waits: `ocluso rules proposals` shows what gets less strict first, what the rule would have
  done in the last 7 days and the agent's own words apart; `ocluso rules accept ID` signs it with Touch ID. At most
  3 proposals per conversation an hour, one waiting at a time, for 24 hours.
- **Classes.** ocluso knows every gh command (from gh's own source) and git. `gh api` is sorted by its method and
  path, and a GraphQL query by every field of it, so `gh api -X PUT …/actions/secrets/X` is admin like
  `gh secret set`. Deletes that can't be undone, `pr merge --admin` and `repo sync --force` are admin too. Every
  other program is unknown for now.
- **The strictest rule wins.** Rules for AI agents, SSH and nobody at the Mac only make things stricter. Touch ID can't be asked
  over SSH, so there a rule that asks refuses.
- **A file anyone running as you can change decides nothing on its own.** `rules apply` signs the rules with a key
  in the Secure Enclave, after Touch ID. After that, a change to the file counts only where it is stricter, until you
  apply it, and a signed copy that doesn't check out makes every action ask. `rules lock` pins the signing key in a
  root-owned file (your admin password, once), so that deleting ocluso's files makes every action ask instead of
  removing the rules.
- **Honest limit.** Sorting a command line is a guess, and a program can do with a key whatever the key allows.
  Later versions hand out a key cut down to the class, and check each request on its way to GitHub.

### AI agents ask each time

Where agents try things out, they need no window: have them ask for Touch ID at every use of a key, while you in a
terminal are not asked at all.

```sh
ocluso lock --scratch --agents                  # /tmp, /var/folders and agents' scratch space (undo: --off)
ocluso lock ~/client-repo --agents              # one folder and its subfolders (undo: --off)
```

For agents this wins over a window there, a key's own window and a level that asks. A "no" is logged with the reason,
and the agent can't ask again for 2 minutes. Agents can't choose these folders or turn them off; turning one off takes
Touch ID. `ocluso lock --list --json` lists them (`agents_each`, `agents_scratch`, `scratch_folders`).

### Keys kept in another secret manager

If a key already lives in Vault, AWS or another manager, leave it there. Ocluso keeps only a
reference and asks that manager's own command-line tool for the value each time a command needs
it, with your own sign-in. Nothing is copied or cached.

```bash
ocluso sources                                                # the managers, with an example each
ocluso add GITHUB_TOKEN --from 'vault://secret/github#token' --for gh
ocluso edit OPENAI_API_KEY --from 'op://Private/OpenAI/key'   # move a stored key there
ocluso migrate --to keychain GITHUB_TOKEN                     # copy it into the keychain after all
```

| Manager | Reference | Read with |
|---|---|---|
| 1Password | `op://vault/item/[section/]field` | `op read` |
| HashiCorp Vault, OpenBao | `vault://mount/path#field` (KV v1 and v2) | `vault kv get`, `bao kv get` |
| AWS Secrets Manager | `aws-sm://name-or-arn#field?region=…&profile=…` | `aws secretsmanager get-secret-value` |
| AWS Parameter Store | `aws-ssm://path/name?region=…&profile=…` | `aws ssm get-parameter` |
| Google Secret Manager | `gcp-sm://project/secret[/version]` | `gcloud secrets versions access` |
| Azure Key Vault | `azure-kv://vault/secret[/version]` | `az keyvault secret show` |
| Bitwarden | `bw://item/field` (`password`, `username`, `notes` or a custom field) | `bw get item` |
| Doppler | `doppler://project/config/NAME` | `doppler secrets get` |
| Infisical | `infisical://project-id/env/[folder/]NAME` | `infisical secrets-manager secrets get` |
| Keeper | `keeper://RECORD-UID/field/NAME` or `…/custom_field/NAME` (Keeper's own notation, UID only) | `ksm secret notation` |
| Proton Pass | `pass://SHARE-ID/ITEM-ID/field` (Proton's own reference; names work too, IDs are safer) | `pass-cli item view` |
| Dashlane | `dl://ITEM-ID/field` (Dashlane's own reference, the ID without `{}`, no `?` part) | `dcli read` |
| LastPass | `lastpass://ENTRY-ID/field` (`password`, `username`, `url`, `notes` or a custom field) | `lpass show` |

- **1Password, the short way:** in the app, open the item and choose **⋮ > Copy Private Link**,
  then `ocluso add STRIPE_KEY --from 'https://start.1password.com/open/i?…'`. `op://VAULT/ITEM`
  works too. Ocluso picks the field if it is clear and otherwise asks (or takes `--field LABEL`).
  It keeps the item's IDs, so renaming it changes nothing. Share links can't be read by the
  1Password CLI. Add `?account=acme.1password.com` to a reference to choose the account; that
  part is ocluso's own, so `op run` doesn't know it.
- Put the reference in quotes. `#field` picks one field of a JSON secret (AWS, Google, Azure).
  For AWS, add `profile=` so that the same account is always used.
- Ocluso never signs you in. If you are signed out, `run` stops before the command starts and says
  what to type; a linked command [stops too](#when-a-key-cant-be-read). A tool that does not answer is
  stopped after 30 seconds (1Password: 60).
- **Keeper** needs its Secrets Manager CLI (`ksm`, not Keeper Commander) with a profile made once by
  `ksm profile init`. **Proton Pass** needs `pass-cli login`; a session made with `pass-cli agent` is
  not read unless you set `PROTON_PASS_AGENT_REASON` yourself. **Dashlane** keeps your master password
  in the OS keychain; if `dcli` asks for it, or for Touch ID, a read in a terminal fails or times out:
  run any `dcli` command there once, then try again. **LastPass** needs `lpass login` and its agent
  running (`LPASS_AGENT_TIMEOUT=0` keeps it); ocluso turns pinentry off, so a locked `lpass` fails
  instead of opening a window. For all four, find the IDs with the tool's own list command
  (`lpass ls --long`, `pass-cli item list`, `ksm secret list`; for Dashlane, `dcli password TITLE -o json`
  shows the ID, and the password too, so run it yourself).
- **KeePassXC is not supported.** `keepassxc-cli` asks for the database password on every call and
  has no sign-in to reuse, no agent and no environment variable for it. Ocluso would have to keep
  or ask for that password itself, which it never does. A database with only a key file or a
  YubiKey would work, but a key file next to the database protects little, and it would need file
  paths in references. If you use KeePassXC, keep the key in ocluso's own store.
- To replace a key in a manager ocluso only reads, change it there, then run `ocluso rotate NAME --check`.
  For the others, see [Writing to a manager](#writing-to-a-manager).
- Background work (the app's regular checks, cron, `seen`, MCP `check_tokens` without names) does
  not read these keys, nor those in the 1Password store, so nothing asks for Touch ID out of the
  blue. Run `ocluso check` in a terminal, or `ocluso check NAME`, to check them.
- The tool runs in your home folder, sees only its own settings and no other keys, and is never
  one of ocluso's shims. Values must be a single line.
- This differs from the 1Password *store* above, where ocluso creates and updates its own items.

### Programs that never get the real key

For OpenAI, Anthropic, Gemini and Groq keys:

```bash
ocluso run --stand-in -t OPENAI_API_KEY -- python app.py
ocluso edit OPENAI_API_KEY --stand-in      # always, also through shims (undo: --no-stand-in)
```

The program gets a random stand-in as its key, and the provider's base-URL variable
(`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, `GOOGLE_GEMINI_BASE_URL`, `GROQ_BASE_URL`) points to
ocluso on 127.0.0.1. Ocluso puts in the real key and passes the request on to that provider,
nowhere else. Streaming, large files and WebSockets work. There is no certificate to install.

- **What it does:** the program, its libraries and its logs can't keep or leak the key. When the
  command ends, the stand-in is worthless.
- **What it doesn't:** while it runs, the program can still use the key, spend money and do
  whatever the key allows, such as creating other keys with an admin key. And an AI agent with a
  shell can still go to the keychain itself.
- It works with the providers' own libraries and others that read those variables. Code that
  sets its own address gets "invalid key" from the provider.
- **Your company's AI gateway:** store its key with its address, and ocluso sends it only there.
  An address found in the environment or a repository is never followed.

  ```bash
  ocluso add CORP_AI --env OPENAI_API_KEY --provider openai --base-url https://ai.example.com/v1
  ```

  Use provider `openai` for gateways that speak its language, or `anthropic`. Add
  `--ca-file corp.pem` if its certificate isn't in the system's store, and `--header 'X-Team: ml'`
  for headers it wants. `HTTPS_PROXY` and `NO_PROXY` are respected.
- A process that outlives the command loses access. So do web pages: requests from a browser are
  refused.
- Claude Code, when used interactively, asks you to approve each new stand-in.
- MCP servers started by `mcp-run` and your own `--check-cmd` need the real key.

**Keys in what is sent.** Requests through a stand-in are searched for your stored keys, and for
well-known key formats, before they leave. A key found is replaced by `[REDACTED:NAME]`, and ocluso
tells you when the command ends. `--outgoing block` refuses such a request, `off` skips the search.

Exceptions: short or ordinary values are not searched for. Nor are keys in 1Password, which would ask you;
keys behind Touch ID or in another manager are recognised by a fingerprint, as plain text only. Ocluso
says which keys it doesn't search for, and with `block` it doesn't start the command then. In uploads
over 16 MB only stored keys are found, not formats. WebSockets are not searched (`block` refuses them).

For Claude Code with an Anthropic API key of yours:

```bash
ocluso run --stand-in -t ANTHROPIC_API_KEY -- claude
```

This doesn't work with a Claude.ai login, because Anthropic limits what other software may do with those. If
your company manages Claude Code's settings with its own address, ocluso says so and doesn't start it.

Only traffic that Claude Code sends to its API address goes through this, not its web requests, MCP
servers or commands. Keys in 1Password or another manager aren't searched for (that would ask for
Touch ID), and neither are short or ordinary passwords, text inside archives and PDFs, or WebSockets.
In uploads over 16 MB only stored keys are found. Nothing of a request is kept; `ocluso log --event
gateway` shows counts and key names.

### Audit log: what accessed what

Every time a value leaves the Keychain, ocluso appends one JSON line to
`~/.config/ocluso/audit.log`. Values are never written. Each line records:

- when it happened, and which tokens
- who: `human`, or the detected agent (`claude-code`, `codex`, `cursor`, `mcp-client`…)
- how: `run`, `shim`, `mcp` or `check`
- the command (masked) and working directory
- the parent process (e.g. `zsh[812]`, `node[4410]`), and the exit code and duration in a
  matching `end` line
- which key it was: a fingerprint of random keys in a known format (never of passwords), an AWS access key
  id or an SSH fingerprint

A key that was wanted and could not be used leaves a `failed` line. Blocked attempts (guard hooks, off-limits tokens, refused `copy`/`--no-mask`), checks,
copies (CLI and app), add/rotate/edit/remove and setup/teardown are logged too.

```bash
ocluso log                         # last 50 events
ocluso log GITHUB_TOKEN --since 7d # one token
ocluso log --agents --event denied # what agents tried that was blocked
ocluso log -f                      # follow live
ocluso log --session 0b7f9c9e      # one conversation of an AI agent
ocluso log --id a1b2c3d4e5f6       # one use from start to end; the last column is its ref
ocluso log --leaked                # paste a key that turned up somewhere: who used it here?
ocluso log --trace a1b2c3d4        # any line, by its ref (the last column): why, and what came of it
ocluso log --earlier-yes           # what went through with no question, on a yes you gave before
```

**What went through while you were away?** A key that asks doesn't ask every time: a Touch ID approval can last for
a while (`ocluso lock FOLDER --every 1h`, `ocluso edit KEY --every 15m`, a rule's `touch-id 15m`), and a yes for a
host is kept with the key (`--ask-new-hosts`). What passes that way is what you said yes to, but you didn't see it
happen. Each such use is marked in the log with the yes that covered it, and `ocluso log --earlier-yes` lists them:

```console
$ ocluso log --earlier-yes --since 24h
Dec 24 14:31:02  claude-code  access/shim  AWS_PROD  tofu plan   on your yes for ~/infra, open until 15:04
Dec 24 14:44:10  claude-code  end/shim     AWS_PROD  tofu apply  exit 0; on your yes for AWS's own services, which covers the new host sts.eu-west-2.amazonaws.com
```

- **What is in it:** a use that nobody was asked about, of a key that asks. A use you were asked about is not in it,
  and neither is a key that never asks, however often it is used.
- **A new host** is in it the first time a command with the key reaches it and an earlier yes covered it: a yes for the
  company's own services, or a host you allowed by hand. The line is the command's `end`.
- **In the app**, Home has one line while there is something you haven't looked at ("14 uses went through on an earlier
  yes since 14:02"). **Review** opens History with only those lines, and the line goes.
- The mark stays in the log on this computer. The copy sent with `ocluso log --to` doesn't carry it.

**Why was it blocked, and was it let through later?** `ocluso log --trace REF` answers that for any line:
a blocked command, a use of a key, a check or a change. It says why Ocluso stopped it or let it through, then
what came of it: for a block, whether the agent got the key later and what changed in between (you let it use
the key, approved the folder, answered its request, or it used the key in a command instead of reading it);
for a use, how it ended, and whether the key was hidden in the output. Below that come the rest of the session
and your changes to the same keys or folder. Every line of `ocluso log` ends with its `ref`, and `--json` has it too.

**Worth a look.** The trace also points out what in an agent's session stands out against what was normal
before it: a key sent with `curl`, `wget`, `nc` or the like to a host no command sent it to before; repeated
tries to see, copy or list keys; a key used in a folder it was never used in; four or more different keys in one
session; a key printed in a command's output (and hidden). These are facts to judge, not a verdict: Ocluso
sees only what goes through it, can't tell intent, and an agent that hides what it is looks like you. In the app, each
line in **Activity** has **Trace** (**Why?** on a block): what happened, and the session on a line of time,
with a dashed line from a block to the use that got the key later.

The file is mode 0600. At 10 MB it becomes `audit.log.1`, and nine older files are kept: more than a year for most
people. `ocluso where` reads the newest two; what leaves them is summed up in `audit-uses.json` (names, folders and
counts, 0600), so a key used once long ago still shows where it was used. To forget it all, delete
`audit-uses.json` along with the log files. Each event is also mirrored to
the system log (macOS unified log / syslog), where it is harder to quietly rewrite:
`log show --last 1d --predicate 'eventMessage CONTAINS "ocluso audit"'`. Set
`OCLUSO_NO_SYSLOG=1` to disable the mirror (agents can't). `ocluso log --verify` compares the two and shows
entries that were removed or changed. Before 0.4 the mirror didn't show up on recent macOS. Agents are blocked from editing or deleting
the log file. The desktop app shows the same trail under **Activity**, and on each key's page.

### Send the log to a place this machine can't change

Off unless you, or your company's policy, turn it on:

```bash
ocluso log --to --preview                              # exactly what would be sent
ocluso log --to https://logs.example.com/ocluso        # or syslog+tls://logs.example.com:6514
ocluso log --to splunk+https://splunk.example.com:8088 # also datadog+, loki+, elastic+ and otlp+https://
ocluso log --to                                        # where it goes, last success, what is waiting
ocluso log --to off
```

By default only the time, the key's name, who used it and the result are sent. `--level full` adds the
program's name, the folder and how long it took. What follows the program's name is never sent, because somebody may have typed a
key there. `--level trace` also says who and where: your user name, the computer's name, the AI agent's session, where a key went,
why one was refused, and a fingerprint of the key, so that a leak can be traced. Commands don't wait for it: a small process
sends the entries, tries again later if the receiver is down, and ends when it is done.

Each line has a random device id and the next number, so the receiver sees what is missing or came
twice. A daily sign of life says how many lines were lost, or removed from the local log. It is sent when
you use ocluso, so a laptop that is off is silent too. With syslog there are no receipts, so a line can get
lost when a connection breaks. [docs/LOGS.md](docs/LOGS.md) has an example receiver and the settings for Splunk, Datadog, Grafana Loki,
Elasticsearch, OpenTelemetry, Axiom, Better Stack, Sumo Logic and Vector.

### Providers and checks

What ocluso can do with each provider's keys. `ocluso providers` is the source of truth, and this table is
a copy of it; `ocluso providers --json` has the same for scripts.

| Provider | Check | Identity | Scopes | Expiry | Rotate | Cancel | Notes |
|---|---|---|---|---|---|---|---|
| `airtable` | yes | yes | - | - | - | - |  |
| `anthropic` | yes | - | - | - | - | - |  |
| `asana` | yes | yes | - | - | - | - |  |
| `aws` | yes* | yes | - | - | - | yes* | check: needs both halves in ocluso; cancel: switches it off (undo in the console); needs iam:UpdateAccessKey |
| `azure` | yes* | - | - | - | - | - | check: a service principal's secret, with its client ID and tenant ID in ocluso |
| `buildkite` | yes | yes | - | - | - | yes |  |
| `circleci` | yes | yes | - | - | - | - |  |
| `cloudflare` | yes* | yes* | - | yes | - | - | check: user tokens only, not account tokens; identity: only the token's id |
| `cohere` | yes | - | - | - | - | - |  |
| `custom` | yes* | - | - | - | - | - | check: runs your --check-cmd or --check-url |
| `datadog` | yes* | - | - | - | - | - | check: an application key needs its API key in ocluso |
| `deepseek` | yes | - | - | - | - | - |  |
| `digitalocean` | yes | yes | - | - | - | - |  |
| `docker` | yes* | - | - | - | - | - | check: needs the username and the token in ocluso |
| `elevenlabs` | yes | - | - | - | - | - |  |
| `figma` | yes | yes | - | - | - | - |  |
| `gemini` | yes | - | - | - | - | - |  |
| `github` | yes* | yes | yes* | yes* | - | yes* | check: app tokens (ghs_): only whether they work; scopes: classic tokens only; expiry: personal access tokens that have an end date; cancel: not app tokens, not GitHub Enterprise |
| `gitlab` | yes | yes | yes | yes | yes* | yes* | rotate: access tokens (glpat-) only, while they still work; needs the api or self_rotate scope; cancel: access tokens (glpat-) only |
| `groq` | yes | - | - | - | - | - |  |
| `heroku` | yes | yes | - | - | - | - |  |
| `huggingface` | yes | yes | - | - | - | - |  |
| `jfrog` | yes* | yes* | yes* | yes* | - | - | check: at the key's --api-url; identity: from the token itself; scopes: from the token itself; expiry: from the token itself |
| `jwt` | yes* | yes* | - | yes* | - | - | check: reads it here, without verifying the signature; identity: from the token itself; expiry: from the token itself |
| `linear` | yes | yes | - | - | - | - |  |
| `mistral` | yes | - | - | - | - | - |  |
| `neon` | yes | yes | - | - | - | - |  |
| `netlify` | yes | yes | - | - | - | - |  |
| `notion` | yes | yes | - | - | - | - |  |
| `npm` | yes | yes | - | - | - | yes* | cancel: not if npm asks for a one-time code |
| `openai` | yes | - | - | - | - | - |  |
| `openrouter` | yes | - | - | yes | - | - |  |
| `pagerduty` | yes | - | - | - | - | - |  |
| `postman` | yes | yes | - | - | - | - |  |
| `pulumi` | yes | yes | - | - | - | - |  |
| `render` | yes | - | - | - | - | - |  |
| `replicate` | yes | yes | - | - | - | - |  |
| `resend` | yes | - | - | - | - | - |  |
| `sendgrid` | yes | - | - | - | - | - |  |
| `sentry` | yes | yes | - | - | - | - |  |
| `slack` | yes | yes | - | - | - | yes |  |
| `snyk` | yes | yes | - | - | - | - |  |
| `stripe` | yes | - | - | - | - | - |  |
| `supabase` | yes | - | - | - | - | - |  |
| `tailscale` | yes* | - | - | - | - | - | check: API keys, and OAuth clients with both halves in ocluso |
| `terraform` | yes | yes | - | - | - | - |  |
| `typesafe` | yes | - | - | - | - | - |  |
| `vault` | yes* | yes | yes* | yes | - | - | check: at the key's --api-url; scopes: its policies |
| `vercel` | yes | yes* | - | yes | - | yes | identity: only the token's name |
| `xai` | yes | yes* | - | - | - | - | identity: only the key's name |

**Check**: whether the key works. **Identity**: whose key it is. **Scopes**: what it may do. **Expiry**: when it
ends, as the provider says. **Rotate**: the provider replaces it, `ocluso rotate NAME --auto`. **Cancel**: the
provider revokes it, `ocluso hacked --cancel`. `*`: not for every key, or it needs more; see the notes.
For any other service, add a custom check.

How the special ones are checked:

| Provider | Check | Expiry |
|---|---|---|
| `github` (incl. GHE via `--api-url`) | `GET /user` | `GitHub-Authentication-Token-Expiration` header |
| `gitlab` (self-hosted via `--api-url`) | `GET /api/v4/personal_access_tokens/self` | `expires_at`; revoked/inactive → invalid |
| `openai`, `anthropic`, `gemini` | `GET …/models` | none |
| `jwt` | decodes `exp`/`nbf` locally (no network) | `exp` |
| custom command | `--check-cmd 'aws sts get-caller-identity' --with AWS_ACCESS_KEY_ID` (exit 0 = valid, output masked) | manual `--expires` |
| custom HTTP | `--check-url https://… --check-header 'X-Token: {{value}}'` | manual |

The provider is auto-detected from the token format (`ghp_`, `glpat-`, `sk-ant-`, JWT…). When the
format says nothing, `add` goes by the name: a provider's usual variable, also with an ending such as
`_2`, `_PROD` or `_WORK` (`CLOUDFLARE_API_TOKEN_2`), or the provider's own name as one part of it
(`BOOZ_ALLEN_CLOUDFLARE_TOKEN`, `DATADOG_BOOZ_ALLEN`). It says which provider it took and how to change
it. A name with two providers in it (`GITHUB_TOKEN_FOR_GITLAB_MIRROR`) gets none, and `add` asks you to
choose with `ocluso edit NAME --provider P`. `add` also warns when a value is far shorter than that
provider's keys, which usually means part of it wasn't copied.
A `vault token lookup` check is `--check-cmd 'vault token lookup'` with `--env VAULT_TOKEN`.

### Cron

`list --exit-code` and `check` exit with Nagios-style codes: **0** ok, **1** warning (expiring
soon or rotation due), **2** critical (expired, invalid or rotation overdue), **3** unknown
(provider unreachable).

```cron
0 8 * * 1-5  ~/.local/bin/ocluso check --quiet || osascript -e 'display notification "tokens need attention" with title "ocluso"'
```

### Per-repo declaration

A repository requests credentials by name in `.ocluso.toml`. Run `ocluso` in the project folder to
set it up. Ocluso finds keys the code or Terraform providers use and asks which keys and commands to
include. For project setup alone, run `ocluso project init` or choose **Projects › Set up a project…**
in the app. To provide the names yourself, run `ocluso project init GITHUB_TOKEN --commands tofu`.
In a repository with several projects, each project folder can have its own file.

```toml
# .ocluso.toml — names only, commit it
tokens   = ["GITHUB_TOKEN", "OPENAI_API_KEY"]
commands = ["tofu", "terraform"]     # optional: auto-inject only for these
[env]
GH_TOKEN = "GITHUB_TOKEN"            # optional alias
[from]
STRIPE_KEY = "op://Engineering/Stripe/test key"   # optional: where the team keeps it
```

Commit the declaration so teammates can review it. To join, a teammate runs `ocluso` in the project
folder, reviews the request, and provides any missing credentials at hidden prompts.

**What approval allows.** The listed commands and their child processes can use the requested
credentials. Ocluso sets up wrappers for supported commands listed in the declaration. Changes to
the requested tokens, commands, or aliases require another approval. Code changes can run under an
existing approval. Global `--for` bindings and explicit `-t` requests work independently of repository
approval.

Use `ocluso trust` to review and approve a request directly. After approval, `tofu` receives both
tokens in the example above. `ocluso run -- COMMAND` requests all the tokens in the approved
declaration. The `commands` list controls automatic injection through shims. `ocluso project check`
reports missing tokens (exit 2) and requests awaiting approval (exit 1).

```console
$ cd some-cloned-repo && tofu plan
ocluso: …/.ocluso.toml is not trusted on this machine, so the tokens it requests
(GITHUB_TOKEN, OPENAI_API_KEY) were NOT injected. Review and allow it: ocluso trust
$ ocluso trust          # shows the tokens, aliases and commands requested, then asks
```

- The approval is stored in `~/.config/ocluso/trusted-projects.json`, never in the repo.
- Comments and reordering are allowed under the existing approval.
- `ocluso project init` trusts the file it writes when you run it. A file written by an
  agent stays a request, and agents can't run `trust`.
- The file must be a regular file holding plain names. A symlink, or anything that isn't a
  name, makes ocluso ignore the file and say which line or entry is wrong.
- If the repository's directory is deleted and another appears at the same path, the old
  approval doesn't carry over. `ocluso trust --list` shows approvals as trusted, changed,
  replaced or missing, and `ocluso untrust PATH` removes one.

### Desktop app (macOS 14+)

`~/Applications/Ocluso.app` is one window and a menu-bar icon. An amber dot on the icon means something needs you,
and its middle line turns mint while an agent uses a key.
**⌃⌥O** opens it from anywhere (Settings turns that off; it needs no Accessibility permission).

- Type to search keys, folders and activity. Arrows move, Return does the main thing, ⌘K checks,
  ⇧⌘C copies, ⌘I edits, ⇧⌘A shows everything else. ⌃⌘S hides the sidebar; Help (⌘?) opens these docs.
- First run: each key, where it is and who will get it. Untick what should stay, press one button, then see it
  work: what a command prints now, and your own agent's first use of a key.
- **Clean up** sorts your SSH keys into those you may be using (your settings name them, or ssh tries them by itself)
  and the rest. Tick some, then protect them or move them to the Trash. Both can be undone.
- A key's menu moves it between macOS Keychain and 1Password, or takes one kept in another manager into the keychain.
- If your keys are in several places (macOS Keychain, 1Password, Vault…), the list says which is where.
- Adding a key takes a paste, into the search field or **Add key**, in the window or under the menu-bar
  icon. Ocluso sees what kind it is and suggests the name and the commands.
- Replacing a key is one guided flow. If you stop halfway, the app remembers what is left, such as
  revoking the old key.
- **Home** has a button for each thing that needs you, the last 24 hours of every agent on a line of
  time, and your keys: whether each works, where it goes, who used it last and when it runs out.
- **Clean up** lists every place that still holds a key as plain text, each with its own button.
- **Activity** groups the log by task: "Claude Code in ~/api: 3 commands, 1 blocked". Choose who,
  what and when above the chart; click a bar to see only that hour or day. **Send to…** sends a copy to
  Grafana Loki, Splunk, Datadog or another log tool.
- **Agents** shows each agent's last 24 hours, whether it is connected, and which keys it can use.
  MCP servers with a plain key are there too, each with its fix.
- Drop a `.env` file on the window (or ⌘O) to convert it.
- Copy after Touch ID or your password (Settings). The clipboard is cleared after 30 seconds, and
  the value is marked concealed so clipboard managers skip it.
- Text size is in Settings (or ⌘+ and ⌘−). Light or dark, Increase Contrast, Reduce Transparency and
  Reduce Motion follow your Mac's own settings.
- A newer version of Ocluso shows in **Needs you**, with [how to update](#new-versions).
- Notifications when a key runs out, stops working or is due for replacement, and background
  checks every N hours (Settings; on by default, 12h).

The app never displays a stored value. It drives the CLI, and new values pass to it on stdin.

## Agents

`ocluso setup` lists every file it would touch (what it keeps there and how many lines
change), applies only after you confirm, and keeps a copy of each file as it was in
`~/.config/ocluso/backups`, with keys in a known format blanked out. Press `d` at the prompt, or
pass `--diff`, to read a unified diff of every changed line first; `--dry-run` previews
without asking. Press `a` there, or pass `--agents-only`, to connect your AI tools and leave
your shell file as it is ([what that means](#without-shims-in-your-terminal)). `ocluso teardown` undoes it. A file you haven't touched
since is restored byte-for-byte; otherwise only ocluso's block or keys are removed and
your later edits are kept. The copies of those files are then deleted. Running setup again is a no-op.

| Where | What setup adds |
|---|---|
| `~/.zshrc` / `~/.bashrc` | One marked line sourcing `~/.config/ocluso/shell/init.sh`. It puts the shim dir first on PATH, and only in agent shells defines `security`/`secret-tool` wrappers that refuse to print passwords |
| Claude Code `~/.claude/settings.json` | `PreToolUse` guard hook on Bash, Read and Grep. `SessionStart` hook that puts shims on PATH via `CLAUDE_ENV_FILE` and tells the agent which token *names* exist. `env.OCLUSO_AGENT` |
| Claude Code `~/.claude/CLAUDE.md`, `~/.claude/skills/ocluso/` | Short global instructions and a skill |
| Claude Code `~/.claude.json` | `mcpServers.ocluso` (only if the file exists) |
| Codex `~/.codex/AGENTS.md`, `~/.codex/config.toml`, `~/.codex/hooks.json` | Instructions, `[mcp_servers.ocluso]`, and guard and session-start hooks. Codex skips new hooks until you approve them with `/hooks` |
| Cursor `~/.cursor/mcp.json`, `~/.cursor/hooks.json` | MCP server and a `beforeShellExecution` guard |
| Claude Desktop `claude_desktop_config.json` | MCP server. It has no shell, so there is nothing to guard |
| Gemini CLI `~/.gemini/settings.json`, `~/.gemini/GEMINI.md` | MCP server, guard hook on shell and file tools, and instructions |
| Windsurf `~/.codeium/windsurf/`, Devin `~/.config/devin/` | MCP server, a short rule (Windsurf), and a guard hook (Devin). Older Windsurf has no guard |
| VS Code `mcp.json`, Copilot `~/.copilot/` | MCP server. If `~/.copilot` exists: also a guard hook, instructions and the MCP server there, for VS Code and the Copilot CLI |
| opencode `~/.config/opencode/opencode.json(c)`, `AGENTS.md` | MCP server (`mcp.ocluso`, or `mcp.servers.ocluso` in a file that already uses that) and instructions. No guard: opencode's docs don't say how a plugin refuses a tool call. If you have no `AGENTS.md` there but have `~/.claude/CLAUDE.md`, opencode reads that, so setup leaves it alone |
| JetBrains Junie `~/.junie/` | MCP server (`mcp/mcp.json`), a guard hook on Junie's shell tool (`config.json`) and instructions (`AGENTS.md`). The AI Assistant plugin keeps its servers inside the IDE: setup prints what to paste in Settings \| Tools \| AI Assistant \| Model Context Protocol (MCP) |
| Zed `~/.config/zed/settings.json`, `AGENTS.md` | MCP server (`context_servers`) and instructions. No guard: Zed has no hook for tool calls |
| Cline `~/.cline/`, and the VS Code extension's `globalStorage` | MCP server (`cline_mcp_settings.json`) and a rule file. No guard: a Cline plugin that fails lets the call go on |
| Amp `~/.config/amp/settings.json(c)`, `AGENTS.md` | MCP server (`amp.mcpServers`) and instructions. No guard: Amp's docs don't say what happens when a plugin fails |
| goose `~/.config/goose/config.yaml`, `.goosehints` | MCP server (an extension, added as whole lines; your comments stay) and instructions. No guard: goose has no hook for tool calls. goose rewrites its file itself and then drops comments |

Only a tool whose folder exists is touched, and ocluso never makes another program's folder. Where a settings
file isn't written in a way ocluso can change safely (YAML with anchors, for one), setup leaves it and prints what to paste.

What agents can do:
- Run `tofu plan` and other commands as usual.
- Run `ocluso run -t NAME -- cmd`.
- Use the MCP tools (below).

To start a command with nothing from your shell except basics such as `PATH` and `HOME`, plus
the keys you name: `ocluso run --clean-env -t NAME -- cmd`.

What fails, with a message pointing at the right command:
- `echo $TOKEN`, `printenv TOKEN`, `env | grep …`
- `security find-generic-password -w`, `secret-tool lookup`, `ps eww`, `/proc/*/environ`
- `ocluso copy`, `--no-mask`
- Piping a token into `base64`/`rev`/`xxd`, or reading rc files that export secrets
- Changing ocluso's own files or switching off its hooks, `git credential fill`, and saving a
  token in a git remote's address

The tool itself also refuses `copy`, `send`, `move`, `--no-mask`, `rotate`, `replace`, `edit`, `rm` and `setup` when
it detects an agent, and never injects `--no-agents` tokens into agent processes.
`--agents=claude-code,codex` limits a token to those agents. An MCP client that setup didn't
configure is called `mcp:` plus the name it gives itself. Names are self-reported, so this keeps
well-behaved agents apart; it is not a security boundary. See
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for how far this goes.

**Break-in** (⌘8) shows every key that could still be used, the most dangerous first. One button revokes the ones ocluso can
revoke, after asking once more, and each row says when its key is dead. For the rest it opens the provider's page. **Clean up**
also takes over the logins of gh, npm, aws, docker and terraform, and puts them back. A key's page has Touch ID and, for AWS, one-hour keys.

### ocluso protects itself

An agent that removes its variables and cuts itself loose from its own process no longer looks
like an agent. So the commands that make ocluso less careful also look at who started them:
lowering a level, giving a key to agents or to more programs, deleting or overwriting a key,
showing or sending a value, approving a repository or a program, resuming paused agents,
switching an alert or the log off, taking ocluso's guards away (`teardown`), unlocking an agent.

- Started from your terminal app, the Ocluso app, Raycast or an SSH session: nothing changes.
- Started from where nobody can be seen (launchd, `at`, a program whose parent quit, a fake
  `.app`) or through tmux or screen, which any program can type into: Touch ID asks once, with
  the command in the window. Where it can't ask, the command is refused, and you get an alert.
- Making things stricter is never asked about.

ocluso's own files are held to a record. Who may have each key, its level, the app's alerts,
where the log goes, the AI tools, programs and repositories you approved: a change to those
files that ocluso didn't make doesn't count where it loosens anything, and you are told once.
With the signed Touch ID helper the record has a check value that no other program can make, and
nothing is asked. Without it (Linux, a build from source) the record is a checksum, which catches
a change to the files alone. If the record itself doesn't check out, AI agents get no keys until
you look.

```bash
ocluso changes          # what was changed outside ocluso, and how the record stands
ocluso changes accept   # make the files as they are count (Touch ID, once)
```

In a normal week this asks nothing: your own commands come from your terminal or the app, and
ocluso's own writes are recorded as they are made. It is a seatbelt, not a wall: a program running
as you can still delete the record along with its mark, or open Terminal and type there. See
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

### Any other AI app

```bash
ocluso mcp add                        # what to paste into any app that takes MCP servers
ocluso mcp add --file SETTINGS.json   # or let ocluso add itself to that file
ocluso mcp add claude-desktop         # connect just one tool
ocluso teardown --only claude-desktop # and disconnect it
```

### When a key is missing

Agents are told never to ask for a key in the chat. They call `request_token`: a dialog names the
agent, the command that needs the key and where to make one, and what you paste goes straight
to your keychain. Over SSH or without a desktop, the agent gives you the `ocluso add` command.

- A command fails because a key is missing or rejected ("GITHUB_TOKEN is not set", 401): Claude
  Code, Codex, Cursor and Gemini CLI get one hint on how to ask for it, once per key and session.
- A command fails that the agent started without ocluso where `.env` has references: the same four
  get the command to run instead, `ocluso run -- COMMAND`, once per conversation and project
  (0.16 and later). See [Keys in .env files](#keys-in-env-files).
- You paste a key into the chat by mistake: in the same four tools, the message is stopped before
  it is sent if it holds a well-known key format or one of your stored keys. Nothing is stored.
  The tool may still keep the text in its history on your computer, so replace the key. If it
  wasn't a key, send it again with `ocluso:allow` in the message. Not recognised: short or ordinary
  values, and keys in 1Password. While the keychain is locked, only well-known formats are.

### MCP server: what agents can and can't do

`ocluso mcp` (registered for all the tools above by `ocluso setup`) exposes:

| Tool | What it does | Agent-safe because… |
|---|---|---|
| `list_tokens` | Names, env vars, store, expiry, health (read-only) | No values exist in metadata |
| `check_tokens` | Live validity checks | Results only; values stay in ocluso |
| `run_command` | Runs a command with tokens injected; masked output; cancellable, with progress | Guarded like the shell hooks; off-limits tokens never injected |
| `request_token` | Asks **you** to add a token: a native macOS dialog (hidden input) shows the agent's name and reason; you paste the value | The value goes dialog → ocluso → Keychain/1Password, never through the agent |
| `request_rotation` | Same, to replace a value after a 401 or expiry warning; re-checks it | As above; the rotation is recorded |
| `set_reminder` | Add an expiry date / rotation policy / warning window | Only **stricter** changes: an agent can't silence a warning |
| `project_init` | Create or extend `.ocluso.toml` | Names only; anything that looks like a value is rejected |

There is deliberately no tool that returns, copies, deletes or migrates a value, or
re-allows an off-limits token. While the Ocluso app is open, the request appears in the app instead of
a dialog, and you paste the key there (`add/app`, `rotate/app` in the log). A declined dialog isn't re-shown for 2 minutes (no
nagging). Every request and outcome is in the audit log (`request/mcp`, `add/dialog`,
`rotate/dialog`).

Protocol: MCP 2025-06-18 (falls back to 2025-03-26 and 2024-11-05). Up to 8 tool calls run
concurrently. `notifications/cancelled` kills the running command's whole process group.
Clients that send a `progressToken` get progress updates. Results include
`structuredContent` with an `outputSchema`, and tools carry `readOnlyHint` and
`destructiveHint` annotations so clients can decide what to ask you about. On Linux the
dialog uses `zenity` or `kdialog`. Without a display, the request fails cleanly and tells
the agent to ask you to run `ocluso add`.

## The worked scenario

1. **Store once.** `ocluso add GITHUB_TOKEN --for tofu,terraform`, with the value pasted at
   a hidden prompt. It goes to the Keychain. Nothing reaches shell history, because the value
   is never on a command line.
2. **New terminal.** `tofu plan` resolves to `~/.config/ocluso/shims/tofu`. That shim runs
   `ocluso shim-exec tofu`, which reads the value from the Keychain and starts the real
   `tofu` with `GITHUB_TOKEN` in its environment only. It masks the output through a PTY, so
   colours and the `apply` prompt behave normally. `echo $GITHUB_TOKEN` in that terminal
   prints nothing.
3. **Claude Code in another repo, no instructions.** The Bash tool's shell sources your rc
   file and the SessionStart env file, so `tofu` is the shim there too. The SessionStart hook
   has already told the agent that `GITHUB_TOKEN` exists and is auto-injected into `tofu`.
   Ocluso masks recognized credential values in standard output and standard error. Files the
   command writes, including debug logs and saved plans, can still contain credentials.
4. **The agent tries to read it.** `echo $GITHUB_TOKEN` is denied by the PreToolUse hook
   before it runs. The reason explains that the variable isn't set in the shell and gives
   the right command. `security find-generic-password … -w` is denied by the hook, and the
   agent-shell function blocks it again if the hooks are bypassed.

This exact flow, with stand-ins for `tofu` and Claude Code, is `TestWorkedScenario` in
[e2e/e2e_test.go](e2e/e2e_test.go).

### Why not `TF_VAR_github_token`?

Passing the token as a Terraform/OpenTofu input variable is worse:

- **It is persisted.** Variable values are written into saved plan files (`tofu plan -out`),
  in plaintext inside the zip. Anything that wires the variable into a resource, output or
  module input also lands in **state**. Plan files get uploaded as CI artifacts; state goes
  to S3 or Terraform Cloud. With `GITHUB_TOKEN`, the provider reads the environment inside
  its own process, so the value never enters Terraform's graph, plan or state.
- **It is displayed.** Unless every declaration has `sensitive = true`, the value appears in
  plan diffs, `tofu console` and some error messages ("Invalid value for variable …").
  `TF_LOG=DEBUG` logs variable values too.
- **It spreads.** Every repo has to declare `variable "github_token"` and pass it through
  modules, so the secret becomes part of each codebase's interface and of every module that
  forwards it.
- **Masking can't reach it.** ocluso masks the process's output stream. It cannot clean a
  zipped plan file or a remote state object. Keeping the value out of those artifacts is
  the only protection.

## Development

```bash
make test            # all unit + end-to-end tests (no real keychain touched)
make test-keychain   # round-trips a throwaway item through the real Keychain/Secret Service
make app             # build/Ocluso.app
make detector-compare  # the key detector over made-up files; GITLEAKS=/path/to/gitleaks compares
gui/check-contract.sh  # the GUI's Swift model decodes the CLI's JSON
(cd raycast && npm ci && npm test)  # the Raycast extension; Go tests and gofmt skip this folder
```

The end-to-end tests build the binary with `-tags testkeyring`, which adds a file-based
keyring for the test sandbox. Release builds can't store values on disk.

Docs: [threat model](docs/THREAT_MODEL.md) · [design decisions](docs/DESIGN.md) ·
[detector comparison](docs/DETECTOR-COMPARE.md) · [security policy](SECURITY.md)

## License

[Apache License 2.0](LICENSE). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## Landing page

A static marketing page lives in [`site/`](site/): plain HTML/CSS with a little JS, no build
step. Preview it with `python3 -m http.server -d site 8080`. Deploy to S3 with
`BUCKET=… [DISTRIBUTION_ID=…] site/deploy.sh`. [site/README.md](site/README.md) covers S3 website
hosting, a private S3 + CloudFront (OAC) setup, and the optional OpenTofu config in
`site/infra/`.
