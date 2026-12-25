# Ocluso 0.16.0

Ocluso has a home of its own: the code is at `github.com/ocluso/ocluso`, the website at <https://ocluso.com>, and the
install line is `brew install ocluso/tap/ocluso`. The old addresses are forwarded, so an installed copy keeps updating.

If you installed with Homebrew before: it moves the tap from `deeajayi/tap` to the new name by itself. Homebrew 7 then
wants the tap trusted once more, or it won't load the update: `brew trust ocluso/tap`.

- **A level of care for each key.** `ocluso level` sets one of five: Standard, Ask, Never handed out, Sealed and Vault,
  with `--floor` for the least any key gets.
  - **Sealed (preview):** the signed Mac app keeps the key in a keychain of its own and adds it to requests for the
    hosts, methods and paths you allow. `ocluso holder move NAME` seals a key and `back` returns it; `move --test` tries
    the key before it leaves your keychain. Tools you name can have a sealed key itself, with Touch ID each time.
  - **Vault:** a broker holds the key under its own macOS user. The app installs it through macOS's own password
    window, and it costs your admin password again after updates.
  - **Standard keys are encrypted** (Mac, signed ocluso). The keychain item is encrypted with a secret that macOS gives
    only to Ocluso's own helper, so a program that reads the keychain itself gets bytes of no use and has to ask Ocluso.
    There is nothing to do and no question, and each Touch ID key is tied to that helper. Linux and unsigned builds keep
    keys as before. A seatbelt, not a wall.
- **Rules for what a key may do.** A rule lets a kind of request through, asks, refuses or only notifies: by command,
  agent, time of day, rate, or when nobody is at the Mac. Rules start in watch mode, where they only record what they
  would have done, and changing them takes Touch ID. There are ready-made rules for reading secrets and packs for `aws`
  and `kubectl`, an agent can draft a rule for you to accept, and `rules test --replay` runs your rules over the log you
  already have.
- **For AI agents.**
  - **Pause** keys for one agent conversation or for all agents.
  - **Ask each time:** in folders you choose, an agent needs Touch ID at every use. `lock --session` closes one
    conversation's open keys, and they close when it ends.
  - **Lock down** an agent: its own sandbox, with Ocluso the only way to a key.
  - More AI tools are recognised, one Ocluso doesn't know can be named, and the log says what started a command.
    `report` and `logins` show the logins of opencode, OpenClaw and Hermes.
  - Agents can't switch the app's alerts off.
  - **For agents only:** `ocluso setup` and the first run can connect your AI tools and leave your terminal as it
    is: answer `a` where they ask, or pass `--agents-only`. The choice is remembered, and `ocluso setup --only shell`
    connects the terminal after all.
- **Decoys, alerts and a monthly review.** Decoys are fake keys that work nowhere, planted in files and in the keychain
  (`ocluso decoy plant`). Nothing legitimate uses them, so any use is reported. They are off until you plant them. Many
  new hosts from one program, key or company are one alert with one answer. More refused attempts are
  logged, a key used far more than usual or a tripped rule notifies you once per conversation, and `ocluso review` walks
  through the month.
- **Ask before a new host.** With `ocluso edit KEY --ask-new-hosts`, a command that has the key connects to a host
  that is new for the key only after a yes in Ocluso's own window. Each host asks once; a no, or nobody to ask, gives
  the command HTTP 403 for that host. Uses that nobody was asked about, because an earlier yes covered them, are
  marked in the log: `ocluso log --earlier-yes` lists them, and the app's Home says so while there are some you haven't
  looked at.
- **Keys for some projects only.** `--only` keeps a key to the projects you name, and `--elsewhere touch-id` asks
  everywhere else. Ocluso says which key each folder gets for a variable, and why. Another program under a linked
  command's name asks before it gets a key.
- **Keys for the hour from seven more services:** a GitHub or GitLab sign-in, Tailscale OAuth clients, Cloudflare
  tokens, HashiCorp Vault tokens, JFrog, Kubernetes service accounts and Azure (`azure://`). A sign-in that was refreshed
  is kept.
- **GitHub keys that can push ask for Touch ID** before they change anything. Reading stays without a question.
- **Ocluso looks after itself and what is around it.** Loosening its settings needs a person, and its own files are
  held to a record. A key used over SSH alerts by default and can be allowed or refused. `ocluso running` lists
  programs and containers that hold a key Ocluso didn't give them.
- **Any secret manager as the place for your keys.** Ocluso writes to the managers it reads from, keeps new keys there
  if you choose, and finds a project's keys in them. No store comes first: the first run asks which is the default, and
  Add key offers every one. HashiCorp Vault and AWS were tried against the real thing.
- **From plain text to replaced.**
  - In zsh and bash, a program started without Ocluso in a converted project is named before it runs, with what to
    type instead.
  - `convert` leads into replacing the keys it moved, and `ocluso replace` checks that the old ones are refused.
  - `add --pair` adds a key of several parts in one go: AWS, Azure, Datadog, Docker Hub, Tailscale OAuth.
  - `commit-check` offers a fix for each key that keeps it in Ocluso, and stops passwords that commands name in
    scripts, build files and CI, and PGP private keys.
  - Possible keys are listed apart from sure ones, companies can describe their own key formats, and the detector
    closes the gaps a comparison with Gitleaks showed.
- **A redesigned Mac app.** Home is an overview, then the last hour by project. A key's page says who may use it, where,
  when and how carefully, with the commands that get it and the program behind each. There are pages for each agent and
  each conversation, Settings › Rules, a first run in five steps, a new menu bar panel, and Break-in, Clean up, Report
  and the monthly review in the new look. Sealing a key and setting up the Vault are done in the app. It was checked in
  narrow windows, with larger text, with many keys and with VoiceOver, and twelve faults found by clicking through the
  installed app are fixed.
- **Releases you can check.** The Mac command and its Touch ID helper are signed with a Developer ID, and every archive
  comes with a signed statement that this repository's release workflow built it:
  `gh attestation verify ocluso_*.tar.gz --repo ocluso/ocluso`.
- **Smaller things:**
  - `import --clean` also takes the imported values out of the files, and `~/.npmrc` no longer names a variable every
    project can use.
  - `report` reads every small file in `~/.aws`, lists temporary AWS keys apart, shows `az` sign-ins and service
    principal secrets, and says who else can read a file.
  - `logins check aws` says which AWS keys are dead and offers to delete them.
  - `kube move` puts test clusters on one line and offers to take out those that are gone; other kubeconfig files in
    `~/.kube` are named.
  - `hacked` names the AI tools on the computer, with where to end their logins.
  - `add` picks the provider from names like `CLOUDFLARE_API_TOKEN_2`, and an `ENDPOINT` is not a key.
  - `rm` says where the key is deleted from.
  - `mcp-keys pin`, and `doctor --progress`.
  - `convert` says that a container keeps its keys, and offers Compose secrets.
  - A changed project file can be trusted at the command, and `project init` finds more Terraform keys.
  - `scan-rc`, `dotenv` and `guard-ai` are retired and say what replaces them.
  - Setup still adds its lines to a file an app rewrote while you decided.
  - `gh auth token`, typed by a person where a key is linked to gh, says that this is gh's own login, which Ocluso
    does not keep and so can't hide.
  - Open zsh and bash terminals load an updated shell script at their next prompt, and look again at what was exported
    there. A terminal from before this version has to be reopened once.

Built and not yet run for real: the keychain watch, a root service that sees keychain tools run outside Ocluso.

For Go users: the module is now `github.com/ocluso/ocluso`.
