# Ocluso 0.15.0

- **Plain `ocluso` sets up a laptop, then the project.** It offers once to set up the project you are in, or joins what a
  teammate set up and takes the missing keys. `project init` without names lists the keys the code reads, Terraform
  providers' included, and refuses a name that is no key. Approving a project now connects the commands its file names,
  and a `.ocluso.toml` in a subfolder counts. In the app: Set up a Project… and Key missing.
- **Alerts say more.** An alert about a new host shows the project, the full folder, the conversation and what started the
  command, with a link to the trace. It says whose address it is (the provider's, one you set, another provider's, or
  unknown), names the Kubernetes cluster a login went to, and says a command *connected* there while it had the key, not
  that the key was sent. `ocluso alerts ask` hands an alert to Claude Code (never a key), and `ocluso alerts cloud` looks
  for a cluster in your own cloud account without any AI.
- **Touch ID once for a while.** `ocluso lock FOLDER --every 1h` or `ocluso edit NAME --every 15m`: one Touch ID, then the
  key stays open for the terminal or agent conversation that asked. Ocluso's own window shows who wants which key and
  lets you choose just this once or 15 minutes to 8 hours. Screen lock, sleep and `ocluso lock` close everything.
- **Keys in plain text, as they appear.** The app sends a notification when a new key turns up in shell files and
  history, `.env` and config files, MCP settings, kubeconfig, or the logins of AWS, Docker, Terraform, npm, gh and others.
  zsh and bash name a key you export by hand.
- **Keys in Claude Code's saved approvals.** "Yes, and don't ask again" writes the whole command, key included, to
  `.claude/settings.local.json`. `report` lists those keys and `cleanup` takes the commands out, in your settings and in
  every project Claude Code remembers, after asking. `report` and `logins` also show the logins of Claude Code, Codex and
  Gemini CLI, and the guard keeps agents from reading them.
- **Open terminals forget keys.** `ocluso unset NAME` drops a key's variable in every open terminal, and `cleanup` offers
  to do it for keys it finds in the history.
- **Log export:**
  - Set it up in the app: **Send to…** on the Activity page takes the address, token and, if needed, the server's own
    certificate, shows a line as it would arrive and sends a test before switching on.
  - Your company's address and one of your own can both get a copy, each at its own level.
  - Refused lines are set aside and reported; fields arrive as searchable attributes in OTLP and Datadog.
  - Splunk, Loki, Elasticsearch and the OpenTelemetry Collector are now tested against the real products in Docker
    (`make logtools-test`). Datadog is still tested only with a stand-in.
  - Agents are told how to answer questions from the log (after `ocluso setup`).
- **Moving logins:** `kube move` takes logins with a token and a certificate, as Azure AKS writes them (tried on a real
  AKS cluster), and `logins move aws:dev` moves one profile, registry or host.
- **Agent guard:** refuses `op item get/create/edit/move` as JSON and other ways 1Password prints values; sees keychain
  commands wherever the shell starts one; no longer slows down on long odd commands.
- **Smaller things:**
  - `doctor` and the app say when ocluso was updated and which files still have the older setup.
  - Base64 and base32 copies of a key are masked too.
  - `ocluso view` and the app show settings files with their keys as dots.
  - `gh auth` commands use gh's own login.
  - Agents are told a git command that works (`ocluso run -t NAME -- git …`).
  - 1Password says whether it is connected.
  - `add --force` replaces a value it can't read.
  - Later on Needs you puts a key off.
  - The app uses next to no CPU in the background.
