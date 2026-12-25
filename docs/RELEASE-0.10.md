# Ocluso 0.10.0

- **A new first run**, in the app and the terminal. You see each key, where it is and who will get it. In the app you
  can untick a key, or say what uses it. Then you see what a command prints now, and the app waits for your own
  agent's first use of a key.
- **No keys lying around?** The setup takes your first one: paste it, and Ocluso knows its name and commands.
- **Other secret managers.** Paste a reference such as `op://Private/GitHub/token` where a key goes, and the key stays
  in 1Password, Vault or wherever it is. The list of keys says which is kept where.
- **New SSH keys, made in Ocluso.** For GitHub, a server or signing commits. The private half is never a plain file. The
  app walks you through it, tries the new key alone, and shows each change to your settings first. **Replace with a New
  Key** does the same for an old key, which works until the new one does. In a terminal: `ocluso ssh new`.
- **Clean up many SSH keys at once.** The app shows which hosts each key is for and how old it is. Tick some, then
  protect them or move them to the Trash. Both can be undone.
- A key's menu moves it between macOS Keychain and 1Password.
- **After a break-in**, `ocluso hacked --cancel`, or the app's **Break-in** page, revokes your keys at GitHub, GitLab, npm,
  Slack, Vercel, Buildkite and AWS, and checks that they are dead. For the rest you get the page. This can't be undone,
  except at AWS.
- **Alerts.** The app tells you when a program or agent uses a key for the first time, and when one is refused. In a
  terminal: `ocluso alerts`. An alert comes after the key was used, and only for what goes through Ocluso.
- **Kubernetes Secrets.** `ocluso send DB_PASSWORD k8s:staging/shop/shop-db`, or **Send to Kubernetes** in the app, puts a
  key into a Secret without a file. When you replace the key, the copy in the cluster is replaced too. Secrets that Argo CD,
  Flux, Helm, External Secrets or Sealed Secrets manage are left alone.
- **More places to send a key.** `ocluso send` also writes to Vercel, Cloudflare Workers, GitLab, Netlify, Fly.io, Railway
  and Supabase. It signs in with a token you keep in Ocluso, says who can read the key there, and asks first. When you
  replace the key, the copy is replaced too, unless somebody else changed it.
- **The logins of gh, npm, aws, docker and terraform.** They lie where any program can take them. `ocluso logins move`, or
  Clean up in the app, takes them over. `ocluso logins restore` puts them back. Logins of Hugging Face, PyPI, Vercel,
  Wrangler and gcloud are listed with a better way, and left alone. The guard stops AI agents that try to read docker's, terraform's and these five files,
  or have the programs print a login.
- **More password managers:** Keeper, Proton Pass, Dashlane and LastPass. `ocluso add NAME --from REF`; `ocluso sources`
  has an example for each.
- **More AI tools:** `ocluso setup` connects opencode, JetBrains Junie, Zed, Cline, Amp and goose. Only Junie has a hook that
  can refuse a command, so only Junie gets the guard.
- **A Raycast extension**, in the `raycast` folder: see your keys, check, add and replace them. Not in the Raycast store yet.
- **For companies:** with the rule `approve`, AI agents get certain keys only after a person said yes. Anybody can write the
  server: [docs/APPROVALS.md](https://github.com/ocluso/ocluso/blob/main/docs/APPROVALS.md). `ai_agents` in the summary
  now also counts AI tools that have no guard.
- **Production and admin keys** that you type into `ocluso add` ask for Touch ID at every use, or get the next best
  protection. For the ones you have: `ocluso protect`.
- **Keys that end by themselves.** Commands can get an AWS, Google Cloud or GitHub App key that lasts about an hour.
- **A preview: the broker.** It makes web and git requests with a key, only to hosts you list, so the program that asks
  never gets the key. Off until you set it up, see [docs/BROKER.md](https://github.com/ocluso/ocluso/blob/main/docs/BROKER.md).
- Fixed: new users were told that ocluso "was updated", and the setup counted the keys wrongly.

The new places, password managers and AI tools were tested with stand-ins made from their documentation, not yet with real
accounts. The Raycast extension has not been tried inside Raycast, nor the docker login with real pushes and builds. If one doesn't work for you, please [open an issue](https://github.com/ocluso/ocluso/issues).

None of this stops malware that runs as you. It can still use gh, git and aws while it is there.
