package cli

// This table is the one description of the command line. Help, the man page,
// Tab completion and "did you mean" all come from it. A test compares it with
// the options each command really accepts.

type option struct {
	long, short string
	arg         string // "" = a switch; "[=X]" = the value is optional
	help        string
	values      string // for Tab: a list "a|b", or a kind (see App.values)
}

type command struct {
	name    string
	aliases []string
	group   string // "" = not listed (used by programs, not people)
	main    bool   // on the first help screen
	short   string
	usage   []string // without "ocluso"
	long    string
	opts    []option
	ex      [][2]string // what for, command
	see     string
	human   bool   // AI agents can't run it
	takes   string // what its arguments are, for Tab: a list or a kind; "" = none allowed
	nested  bool   // everything after its first argument belongs to another command
	also    string // other words people try for it
}

const (
	gStart  = "Start"
	gKeys   = "Keys"
	gUse    = "Use them"
	gFiles  = "Projects and files"
	gSafety = "Safety"
	gAgents = "AI tools and shell"
	gStore  = "Where keys are kept"
)

var groups = []string{gStart, gKeys, gUse, gFiles, gSafety, gAgents, gStore}

var (
	oJSON = option{"json", "", "", "print JSON, for scripts", ""}
	oYes  = option{"yes", "y", "", "don't ask", ""}
	oDry  = option{"dry-run", "n", "", "only show what would happen", ""}
)

// metaOpts describe a key; add and edit share them.
var metaOpts = []option{
	{"for", "", "CMD,...", "commands that get the key by themselves, such as gh,tofu", "commands"},
	{"env", "e", "VAR,...", "variable(s) the key is passed in (default: NAME in capitals)", ""},
	{"command-env", "", "CMD=VAR,...", "another variable for one command, such as gh=GH_TOKEN", ""},
	{"provider", "p", "NAME", "usually recognised; all of them: ocluso providers", "providers"},
	{"expires", "", "DATE|30d", "when it runs out; many providers tell ocluso by themselves", ""},
	{"rotate-every", "", "90d", "remind you to replace it", ""},
	{"warn", "", "14d", "how long before that to warn", ""},
	{"no-agents", "", "", "off-limits to AI agents", ""},
	{"agents", "", "[=NAME,...]", "only these AI agents may use it; alone: all of them", "agents"},
	{"locked-agents", "", "", "AI agents get it only while they are locked down (ocluso lockdown)", ""},
	{"no-locked-agents", "", "", "undo --locked-agents", ""},
	{"only", "", "DIR,...", "given only in these folders, below them and in their git worktrees; refused elsewhere", "dirs"},
	{"elsewhere", "", "touch-id", "with --only: ask for Touch ID at each use outside them instead (never: refuse)", "never|touch-id"},
	{"touch-id", "", "", "ask for Touch ID or your password at every use (Mac only)", ""},
	{"keep-in", "", "PLACE", "with --touch-id: a spare copy, in case you lose this Mac", "1password"},
	{"no-touch-id", "", "", "undo --touch-id", ""},
	{"every", "", "15m|1h", "with Touch ID: ask once per this long for each terminal or AI agent conversation, up to 12h (0: at every use)", ""},
	{"stand-in", "", "", "programs never get the real key, only a stand-in (OpenAI, Anthropic, Gemini, Groq)", ""},
	{"no-stand-in", "", "", "undo --stand-in", ""},
	{"record-hosts", "", "", "note which hosts commands connect to while they have it (through a local proxy; nothing is decrypted)", ""},
	{"no-record-hosts", "", "", "undo --record-hosts", ""},
	{"ask-new-hosts", "", "", "ask in Ocluso's window before a command that has it connects to a host that is new for it; a yes is kept (needs the signed Touch ID helper to ask)", ""},
	{"no-ask-new-hosts", "", "", "undo --ask-new-hosts", ""},
	{"allow-host", "", "HOST,...", "with --ask-new-hosts: hosts its commands may connect to without a question, such as api.example.com", ""},
	{"forget-host", "", "HOST,...", "with --ask-new-hosts: ask about these hosts again", ""},
	{"read-only", "", "", "GitHub: it can't push or change anything, so ocluso doesn't ask for Touch ID by itself (it can't see a fine-grained key's rights)", ""},
	{"no-read-only", "", "", "undo --read-only", ""},
	{"ask-to-push", "", "", "GitHub: reads go through; a push or other change asks for Touch ID once an hour for each terminal or AI agent, admin actions every time", ""},
	{"no-ask-to-push", "", "", "undo --ask-to-push", ""},
	{"ask-to-change", "", "", "GitHub, AWS keys and Kubernetes logins: reads go through; a change asks for Touch ID once an hour for each terminal or AI agent, admin actions (secrets, deletes, IAM, exec) every time. Off unless asked for", ""},
	{"no-ask-to-change", "", "", "undo --ask-to-change", ""},
	{"short-lived", "", "", "AWS keys, Tailscale OAuth clients, Cloudflare tokens that make tokens: commands get a key that ends within the hour, never this one. GitHub and GitLab tokens: you sign in once, and commands get keys that end after 8 or 2 hours (ocluso sign-in-app)", ""},
	{"no-short-lived", "", "", "undo --short-lived", ""},
	{"base-url", "", "URL", "a key for your company's AI gateway at this address (OpenAI or Anthropic style)", ""},
	{"ca-file", "", "FILE", "with --base-url: the company's own certificates", "files"},
	{"header", "", "'NAME: VALUE'", "with --base-url: a header the gateway wants (not a secret)", ""},
	{"check-cmd", "", "CMD", "your own check: exit code 0 means the key works", ""},
	{"check-url", "", "URL", "your own check: an address that answers 2xx if the key works", ""},
	{"check-header", "", "TEXT", "a header for it, such as 'Authorization: Bearer {{value}}'", ""},
	{"with", "", "NAME,...", "other keys --check-cmd needs", "names"},
	{"api-url", "", "URL", "your own GitHub Enterprise or GitLab address", ""},
	{"note", "", "TEXT", "a reminder for yourself", ""},
	oJSON,
}

func with(a []option, b ...option) []option { return append(append([]option{}, a...), b...) }

var commands = []*command{
	{name: "start", group: gStart, main: true, short: "move your keys into ocluso and connect your tools",
		usage: []string{"", "start [options]"}, human: true, also: "begin init onboard install",
		long: "Finds the keys in your shell files, this folder's .env and your MCP settings. Shows one plan and asks once; answer `a` there to leave ocluso out of your terminal. Run it again any time: it only does what is left.",
		opts: []option{oYes, oDry, {"for", "", "NAME=COMMAND,...", "which commands use a key; NAME= means only `ocluso run`", ""}, {"skip", "", "NAME,...", "leave these keys where they are", ""},
			{"no-check", "", "", "don't ask the providers whether the keys work", ""}, {"json", "", "", "print the plan as JSON (with --dry-run)", ""},
			{"agents-only", "", "", "connect your AI tools, and leave ocluso out of your terminal", ""}},
		ex: [][2]string{{"Set everything up", "ocluso"}, {"See the plan, change nothing", "ocluso start --dry-run"}}, see: "doctor, teardown"},
	{name: "report", group: gStart, main: true, short: "which of your keys could any program read right now?",
		usage: []string{"report [--share | --summary] [--json]"}, also: "scan audit-keys",
		long: "Looks at your files and changes nothing. Counts only keys it is sure of; values that only a name or a command says are keys are listed apart, as possible keys.",
		opts: []option{oJSON, {"share", "", "", "one line to post, without names", ""}, {"summary", "", "", "numbers only, for a company to collect", ""}},
		ex:   [][2]string{{"Have a look", "ocluso report"}, {"Numbers for your company", "ocluso report --summary --json"}}, see: "start, seen"},
	{name: "doctor", group: gStart, main: true, short: "is everything working, and if not, what to type",
		usage: []string{"doctor [--quiet] [--json [--progress]]"}, also: "diagnose fix health debug verify-setup",
		long: "Offline, and changes nothing. Exit code: 0 fine, 1 warning, 2 problem.",
		opts: []option{{"quiet", "q", "", "only show problems", ""}, oJSON, {"progress", "", "", "with --json: a line as each group of checks starts, the result last", ""}},
		ex:   [][2]string{{"Something is not working", "ocluso doctor"}, {"In a script", "ocluso doctor --quiet || echo 'ocluso needs a look'"}}, see: "check, setup"},

	{name: "list", aliases: []string{"ls", "status"}, group: gKeys, main: true, short: "your keys: do they work, when do they run out, who uses them",
		usage: []string{"list [NAME...] [--all] [--json]"}, takes: "names", also: "keys tokens all secrets names",
		long: "Offline. Never shows a value. --exit-code gives 0 fine, 1 warning, 2 problem, 3 unknown.",
		opts: []option{{"all", "a", "", "every detail: variables, provider, last replaced", ""}, {"quiet", "q", "", "names only, one per line", ""}, oJSON, {"exit-code", "", "", "exit with 1, 2 or 3 if a key needs attention", ""}},
		ex:   [][2]string{{"All your keys", "ocluso list"}, {"One key, every detail", "ocluso list GITHUB_TOKEN --all"}}, see: "check, where"},
	{name: "add", group: gKeys, main: true, short: "store a key",
		usage: []string{"add NAME [options]", "add NAME --from REFERENCE", "add NAME --aws-profile PROFILE", "add NAME --pair [options]"}, takes: "any", also: "new create save set put insert",
		long: "Asks for the value without showing it. It goes to your keychain, not to a file or your shell history.",
		opts: with(metaOpts,
			option{"from", "", "REFERENCE", "kept in another secret manager and read there each time; see: ocluso sources", ""},
			option{"field", "", "NAME", "which field, if the 1Password item has several", ""},
			option{"aws-profile", "", "PROFILE", "use an AWS profile: temporary credentials, nothing stored", "aws"},
			option{"pair", "", "", "a key of several parts (AWS, Azure, Datadog, Docker Hub, Tailscale OAuth): asks for all, stores all or none", ""},
			option{"stdin", "", "", "read the value from a pipe", ""},
			option{"from-env", "", "[=VAR]", "take the value from this terminal's variable", ""},
			option{"from-rc", "", "FILE:LINE", "take it from a line that cleanup --dry-run lists", ""},
			option{"check", "", "", "ask the provider whether it works", ""},
			option{"store", "", "PLACE", "where to keep this one: keychain, 1password, or a place in another secret manager such as vault://secret/team", ""},
			option{"force", "f", "", "replace a key that has this name", ""}),
		ex: [][2]string{{"Paste a GitHub token; gh and tofu get it by themselves", "ocluso add GITHUB_TOKEN --for gh,tofu"},
			{"A key that stays in 1Password", "ocluso add STRIPE_KEY --from 'op://Work/Stripe/key'"},
			{"Ask for Touch ID at every use", "ocluso add PROD_DB_URL --touch-id --keep-in 1password"},
			{"Both halves of an AWS access key", "ocluso add AWS_ACCESS_KEY_ID --pair --short-lived --for aws,tofu"},
			{"From the clipboard (macOS)", "pbpaste | ocluso add OPENAI_API_KEY --stdin"}}, see: "edit, import, sources"},
	{name: "edit", group: gKeys, short: "change who gets a key, reminders, anything but its value",
		usage: []string{"edit NAME [options]"}, human: true, takes: "names", also: "change modify configure update-key",
		opts: with(metaOpts,
			option{"from", "", "REFERENCE", "read it from another secret manager from now on", ""},
			option{"field", "", "NAME", "which field, if the 1Password item has several", ""},
			option{"check", "", "", "with --from: ask the provider whether that key works", ""},
			option{"force", "f", "", "with --from: accept a value that differs or is old", ""},
			option{"clear-check", "", "", "remove your own check", ""},
			option{"like", "", "NAME", "with --short-lived, for Cloudflare: tokens made for the hour get the rights of this key", "names"},
			option{"everywhere", "", "", "undo --only: a key for every folder", ""},
			option{"remote", "", "[=default]", "hand it out in SSH sessions without an alert (only at the Mac, with Touch ID where it has it); =default: follow ocluso remote again", ""},
			option{"no-remote", "", "", "refuse it in SSH sessions", ""},
			option{"level", "", "LEVEL", "how careful: standard, ask, never-handed-out or vault (see ocluso level). AI agents may raise it; lowering is for you, with Touch ID", "levels"}),
		ex: [][2]string{{"npm gets it from now on", "ocluso edit NPM_TOKEN --for npm"}, {"Only in this project and its worktrees", "ocluso edit CLIENT_TOKEN --only ."}, {"Only Claude Code may use it", "ocluso edit GITHUB_TOKEN --agents=claude-code"},
			{"Through your company's AI gateway", "ocluso edit OPENAI_API_KEY --base-url https://ai.example.com/v1"}, {"Touch ID before each use", "ocluso edit STRIPE_KEY --level ask"}}, see: "map, rotate, level"},
	{name: "rotate", group: gKeys, main: true, short: "replace a key's value",
		usage: []string{"rotate NAME [options]"}, human: true, takes: "names", also: "renew update refresh roll change-value",
		long: "Asks for the new value without showing it. ocluso remembers a fingerprint of the old one, so that it is recognised if it turns up again.\n\n" +
			"A key kept in Vault, AWS, Google Cloud, Azure, Doppler or Infisical gets its new value written there, after you say yes: everyone who reads it there gets it. Other fields of the same secret are kept. " +
			"For such a key --check alone, at a terminal, looks whether the key was replaced there; with a value from --stdin or --from-env it asks the provider first, as usual. For a key in a manager ocluso only reads, --check always only looks.",
		opts: []option{{"check", "", "", "ask the provider first: a rejected value is not stored", ""}, {"expires", "", "DATE|30d", "when the new one runs out", ""},
			{"auto", "", "", "GitLab only: GitLab replaces it, and the old one stops working at once", ""}, {"stdin", "", "", "read the value from a pipe", ""},
			{"from-env", "", "[=VAR]", "take the value from this terminal's variable", ""}, {"no-send", "", "", "leave the copies that `ocluso send` made as they are", ""}, {"force", "f", "", "accept a value that was replaced before", ""}, {"yes", "y", "", "with --auto, or a key kept in another secret manager: don't ask", ""}},
		ex: [][2]string{{"Paste the new key and test it", "ocluso rotate GITHUB_TOKEN --check"}, {"With a new end date", "ocluso rotate NPM_TOKEN --expires 90d"}}, see: "check, impact, where, send"},
	{name: "replace", group: gKeys, short: "new keys for those that lay in plain text; old ones ended",
		usage: []string{"replace [NAME...] [--no-open]", "replace --list [--json]", "replace --ended NAME...", "replace --leave NAME..."}, human: true, takes: "names", also: "unreplaced renew-all roll-all revoke-old moved",
		long: "A key taken out of a file is still the same key: its old value works wherever it was copied, until the provider has a new key and refuses the old one. Without a name, this lists the keys that were moved and never replaced, and in a terminal goes through them. Each asks first, after showing what else holds the old key.\n\n" +
			"AWS and GitLab make the new key themselves, and OpenAI does with an admin key stored as OPENAI_ADMIN_KEY. For the rest you make it on the provider's page, which is opened, and paste it. GitHub, npm, Slack, Vercel and Buildkite then revoke the old one for ocluso; at Stripe you rotate the key on its page.\n\n" +
			"Then ocluso asks the provider with the old value: only a refusal counts. A key that still works, or can't be checked, stays on the list. The old value is held in memory for that question and never written.",
		opts: []option{{"list", "", "", "only list what is left", ""}, oJSON, {"ended", "", "", "you ended the old key yourself: take it off the list (ocluso can't check any more)", ""},
			{"leave", "", "", "it needs no replacing, a test key for example: don't list it", ""}, {"no-open", "", "", "don't open the provider's page in the browser", ""}},
		ex: [][2]string{{"What is left, and go through it", "ocluso replace"}, {"One key", "ocluso replace STRIPE_KEY"}, {"For a script", "ocluso replace --list --json"}}, see: "rotate, impact, convert, hacked"},
	{name: "check", group: gKeys, main: true, short: "ask the providers whether your keys work",
		usage: []string{"check [NAME...] [--quiet] [--json]"}, takes: "names", also: "test verify validate ping",
		long: "Exit code: 0 fine, 1 warning, 2 problem, 3 unknown (provider not reached).",
		opts: []option{{"quiet", "q", "", "only show problems", ""}, oJSON},
		ex:   [][2]string{{"All keys", "ocluso check"}, {"One key", "ocluso check GITHUB_TOKEN"}}, see: "list, providers"},
	{name: "rm", aliases: []string{"remove", "delete"}, group: gKeys, main: true, short: "delete a key from ocluso",
		usage: []string{"rm NAME [--yes]"}, human: true, takes: "names", also: "del forget drop erase destroy",
		long: "It keeps working at its provider until you cancel it there.",
		opts: []option{oYes}, ex: [][2]string{{"Delete one", "ocluso rm OLD_TOKEN"}, {"Without the question", "ocluso rm OLD_TOKEN --yes"}}, see: "hacked"},
	{name: "copy", group: gKeys, short: "copy a key to the clipboard, cleared after 30 seconds",
		usage: []string{"copy NAME [--clear-after 30s]"}, human: true, takes: "names", also: "clip clipboard cp paste",
		opts: []option{{"clear-after", "", "30s", "how long it stays there (1s to 10m)", ""}},
		ex:   [][2]string{{"Paste it somewhere", "ocluso copy GITHUB_TOKEN"}, {"Keep it for two minutes", "ocluso copy GITHUB_TOKEN --clear-after 2m"}}},
	{name: "send", group: gKeys, short: "put a key into GitHub, Vercel, Kubernetes...; track copies",
		usage: []string{"send NAME github:OWNER/REPO [--as SECRET] [--app APP | --env ENVIRONMENT]", "send NAME PLACE [--as VARIABLE] [--env ENVIRONMENT] [--login TOKEN]", "send NAME k8s:CONTEXT/NAMESPACE/SECRET [--as KEY] [--dry-run]", "send NAME --by-hand PLACE", "send NAME", "send"}, human: true, takes: "names", also: "push upload deploy cloud secrets actions copies vercel cloudflare workers gitlab netlify fly railway supabase kubernetes k8s secret",
		long: "The key goes to GitHub through GitHub's own tool, gh, which encrypts it first. It is never shown. When you replace the key with `ocluso rotate`, the copy is replaced too, unless somebody changed it on GitHub meanwhile.\n\n" +
			"Other places: " + siteForms() + ".\n\n" +
			"There ocluso signs in with a token you keep in ocluso, such as VERCEL_TOKEN, and talks to the vendor itself. It says who can read the key there, and when the new value counts, before it asks. Cloudflare and Supabase use it at once; GitLab from the next job; the others from your next deployment.\n\n" +
			"To a Kubernetes Secret it goes through kubectl and your own login. It is created if it doesn't exist, and other values in it stay as they are. Ocluso remembers the cluster's address, so a context that later stands for another cluster doesn't get the key. It leaves Secrets alone that Argo CD, Flux, Helm, External Secrets or Sealed Secrets manage.\n\n" +
			"For places ocluso can't change (Cursor, Devin, a server), note the copy with --by-hand. Ocluso then reminds you after you replace the key.\n\n" +
			"With only a NAME, it brings old copies up to date. Alone, it lists all copies. A company's GitHub server: github:HOST/OWNER/REPO. The repository of this folder: github",
		opts: []option{{"as", "", "SECRET", "the secret's or variable's name there, or the key inside a Kubernetes Secret (default: the key's variable)", ""}, {"app", "", "APP", "who gets it: actions (default), dependabot or codespaces", "actions|dependabot|codespaces"},
			{"env", "", "ENVIRONMENT", "only for this deployment environment. Vercel, Netlify and Railway: production if you don't say", ""}, {"login", "", "TOKEN", "not GitHub or Kubernetes: the token in ocluso that signs in there", "names"}, {"all-branches", "", "", "GitLab: also for branches that aren't protected", ""}, {"by-hand", "", "PLACE", "note a copy you put somewhere yourself, or that it is up to date again", ""},
			{"forget", "", "PLACE", "stop tracking a copy; it stays where it is", ""}, {"dry-run", "n", "", "with Kubernetes: only show what would happen", ""}, {"json", "", "", "with --dry-run: as JSON (for the app)", ""}, {"server", "", "URL", "with Kubernetes: only if the context stands for this cluster", ""}, oYes, {"force", "f", "", "with --yes: also replace a secret that ocluso didn't put there", ""}},
		ex:  [][2]string{{"For GitHub Actions", "ocluso send OPENAI_API_KEY github:acme/shop"}, {"For a Vercel project", "ocluso send STRIPE_API_KEY vercel:acme/shop"}, {"Into a Kubernetes Secret", "ocluso send DB_PASSWORD k8s:staging/shop/shop-db"}, {"You pasted it into Cursor", "ocluso send OPENAI_API_KEY --by-hand Cursor"}, {"All copies", "ocluso send"}},
		see: "rotate, where, hacked"},
	{name: "providers", group: gKeys, short: "what ocluso can do with each service's keys", usage: []string{"providers [--json]"}, opts: []option{oJSON},
		long: "Whether ocluso can check a key there, learn whose it is, what it may do and when it ends, have it replaced (rotate --auto) or cancelled (hacked --cancel). A * means not for every key; the notes say when.",
		ex:   [][2]string{{"List them", "ocluso providers"}, {"Find one", "ocluso providers | grep -i slack"}}, see: "check, rotate, hacked"},

	{name: "run", aliases: []string{"exec"}, group: gUse, main: true, short: "run a command with keys in its environment",
		usage: []string{"run [options] -- COMMAND [ARGS...]"}, takes: "nested", nested: true, also: "with inject use-in",
		long: "Keys that show up in the output are hidden. Without -t or -e, the command gets the keys linked to it, and those this project asks for and you approved. A program started without it in a folder whose .env has references gets the text ocluso://NAME where a key should be. In zsh and bash, your terminal says so before such a program runs, once per project and terminal, with the command to type instead. Off: export OCLUSO_NO_START_HINT=1",
		opts: []option{{"token", "t", "NAME,...", "a key to pass on (repeat for more)", "names"}, {"env", "e", "VAR=NAME", "pass key NAME as $VAR, this time only", ""},
			{"env-file", "", "FILE", "use the ocluso:// lines of this file instead of .env", "files"}, {"no-project", "", "", "ignore what this folder asks for", ""},
			{"file", "", "FILE", "fill in the ocluso:// values of a config file; {} in COMMAND is its path (VAR=FILE: put it in $VAR)", "files"},
			{"stand-in", "", "[=NAME]", "the command gets a stand-in, never the real key (OpenAI, Anthropic, Gemini, Groq)", "names"},
			{"outgoing", "", "WHAT", "with a stand-in: what to do with keys found in its requests", "redact|block|off"},
			{"clean-env", "", "", "pass on PATH, HOME and other basics plus these keys, nothing else", ""},
			{"pty", "", "MODE", "terminal for the command", "auto|always|never"}, {"no-mask", "", "", "show keys in the output (only you, in a terminal)", ""}},
		ex: [][2]string{{"One key for one script", "ocluso run -t OPENAI_API_KEY -- python eval.py"}, {"This project's keys", "ocluso run -- npm run dev"},
			{"A config file with ocluso:// values", "ocluso run --file config.yml -- myapp --config {}"},
			{"Under another variable", "ocluso run -e GH_TOKEN=github-work -- gh pr list"}}, see: "edit --for, convert"},
	{name: "guard-ai", group: "", short: "run Claude Code so that your other keys stay out of its requests",
		usage: []string{"guard-ai -t NAME [--outgoing block] -- claude [ARGS...]"}, takes: "nested", nested: true, also: "claude ai gateway proxy",
		long: "Claude Code gets a stand-in for your API key. Any other stored key it would send is taken out. Not for Claude.ai logins.",
		opts: []option{{"token", "t", "NAME,...", "your API key", "names"}, {"outgoing", "", "WHAT", "take keys out, or block the request", "redact|block"}},
		ex:   [][2]string{{"Claude Code", "ocluso guard-ai -t ANTHROPIC_API_KEY -- claude"}, {"Stop a request that holds a key", "ocluso guard-ai -t ANTHROPIC_API_KEY --outgoing block -- claude"}}, see: "run --stand-in, policy"},
	{name: "map", group: gUse, short: "which variable each key is passed in", usage: []string{"map", "map NAME VAR... [--for CMD]"}, takes: "names", also: "mapping alias vars",
		opts: []option{{"for", "", "CMD", "only for this command", "commands"}, oJSON},
		ex:   [][2]string{{"Show all", "ocluso map"}, {"gh wants GH_TOKEN", "ocluso map GITHUB_TOKEN GH_TOKEN --for gh"}}, see: "unmap"},
	{name: "unmap", group: gUse, short: "stop passing a key in a variable", usage: []string{"unmap NAME VAR... [--for CMD]"}, human: true, takes: "names",
		opts: []option{{"for", "", "CMD", "only for this command", "commands"}, oJSON},
		ex:   [][2]string{{"Everywhere", "ocluso unmap GITHUB_TOKEN GH_TOKEN"}, {"For one command", "ocluso unmap GITHUB_TOKEN GH_TOKEN --for gh"}}, see: "map"},
	{name: "use", group: gUse, short: "another key in this folder only", usage: []string{"use [--all] [--json]", "use USUAL=OTHER", "use --remove USUAL"}, takes: "names", also: "switch context",
		long: "Stays on this machine. Everything here that would get USUAL gets OTHER.",
		opts: []option{{"all", "", "", "show the choices for every folder", ""}, {"remove", "", "NAME,...", "back to the usual key", "names"}, oJSON},
		ex:   [][2]string{{"A client's GitHub token here", "ocluso use GITHUB_TOKEN=github-client"}, {"Undo", "ocluso use --remove GITHUB_TOKEN"}}, see: "which"},
	{name: "which", group: gUse, short: "which key each folder gets for a variable, and why", usage: []string{"which VARIABLE [--json]"}, takes: "vars", opts: []option{oJSON}, also: "resolve variable scope why",
		long: "In a folder, the first of these decides: your choice with `ocluso use`, an approved .env file (for `ocluso run` and commands of `ocluso shims add`), a key kept to the folder (--only), the approved .ocluso.toml, then your key for every project. Lists the folders ocluso knows, what any other folder gets, and the keys kept to some folders. It reads names, never a key. Linked config files, such as .npmrc, are not looked at.",
		ex:   [][2]string{{"Who gets which OpenAI key?", "ocluso which OPENAI_API_KEY"}, {"For a script", "ocluso which GITHUB_TOKEN --json"}}, see: "use, where, map"},
	{name: "shims", group: gUse, short: "commands that get their keys by themselves", usage: []string{"shims", "shims add|rm CMD...", "shims optional|required CMD...|--all", "shims sync"}, takes: "list|add|rm|optional|required|sync", also: "shim links fail open closed",
		long: "When a command's key can't be read, the command is not started, because it could go on with another login it finds. `ocluso shims optional CMD` lets it run without the key, with a warning; `required` undoes that. For one run: OCLUSO_NO_INJECT=1 CMD. Help, --version, shell completion and signing in always run.",
		opts: []option{{"all", "", "", "with optional or required: every command", ""}},
		ex:   [][2]string{{"Show them", "ocluso shims"}, {"npm gets this project's keys", "ocluso shims add npm"}, {"make may run without its key", "ocluso shims optional make"}}, see: "edit --for"},
	{name: "programs", group: gSafety, short: "which program each command name stands for when it gets a key", takes: "allow|forget", also: "program binary path checksum hash impostor",
		usage: []string{"programs [--json] [--key NAME]", "programs allow COMMAND [PROGRAM]", "programs forget COMMAND"},
		long:  "A key is linked to a name, such as gh. ocluso remembers which program that is when you link the key, by its place and checksum. Updates by Homebrew or a version manager, new versions signed by the same developer, scripts edited in place, and programs only an administrator can change get the key without a question. Another program with that name asks for Touch ID once; one in a temporary folder or the current repository gets nothing, unless you allow the one in the repository. `ocluso run -t KEY -- PROGRAM` is not checked: there you name both. --json also lists each command with what PATH finds for it today and what its next use with a key would do, without asking or remembering anything.",
		opts:  []option{oJSON, {"key", "", "NAME", "only the commands of this key", ""}},
		ex:    [][2]string{{"Which ones are known?", "ocluso programs"}, {"This project's own terraform is fine", "ocluso programs allow terraform ./bin/terraform"}}, see: "shims, which"},
	{name: "login", group: gUse, short: "sign in to the AWS profile behind a key", usage: []string{"login NAME"}, human: true, takes: "names", also: "signin sso",
		ex: [][2]string{{"Sign in", "ocluso login aws-work"}, {"Add such a key first", "ocluso add aws-work --aws-profile work"}}, see: "aws-profiles"},
	{name: "aws-profiles", group: gUse, short: "AWS profiles on this machine", usage: []string{"aws-profiles [--json]"}, opts: []option{oJSON},
		ex: [][2]string{{"List them", "ocluso aws-profiles"}, {"Use one as a key", "ocluso add aws-work --aws-profile work"}}, see: "login"},

	{name: "convert", group: gFiles, main: true, short: "move the keys in this folder's .env into ocluso",
		usage: []string{"convert [FILE...] [options]", "convert --example [FILE]"}, human: true, takes: "files", also: "env-file migrate-env tfvars npmrc compose",
		long: "The file keeps VAR=ocluso://NAME. Shows the plan and asks once. Also takes terraform.tfvars, .npmrc, .yarnrc.yml and compose.yaml (the program then gets the key as a variable), and any other config file (start the program with run --file).",
		opts: []option{{"only", "", "VAR,...", "only these variables", ""}, oDry, oYes, {"no-shim", "", "", "don't link the command that starts the project", ""},
			{"example", "", "", "write .env.example for teammates: names, no values", ""}, {"vault", "", "NAME|PLACE", "find the keys in this 1Password vault, or at a place in another secret manager such as vault://secret/team, and write their addresses", ""}, {"need", "", "NAME,...", "add keys this project needs: asks for each, hidden", ""}, oJSON},
		ex: [][2]string{{"See the plan", "ocluso convert --dry-run"}, {"Terraform variables", "ocluso convert terraform.tfvars"}, {"For your team", "ocluso convert --example"}}, see: "dotenv, trust, import"},
	{name: "keep", group: gFiles, short: "take in a key that is a file: SSH key, .pem, .p8, .p12",
		usage: []string{"keep FILE... [options]", "keep --find [FOLDER...]", "keep --back NAME [FILE]"}, human: true, takes: "files", also: "file pem p8 p12 download certificate keyfile service-account",
		long: "Shows the plan and asks. The file is stored, read back, and only then deleted, with identical copies next to it. If a settings file still points at it, it stays.\n\n" +
			"An SSH key is never handed out: ssh and git ask ocluso to sign. For any other key file, `ocluso run -t NAME -- COMMAND {}` puts the path of a temporary copy in place of {}, and in the key's variable. The copy goes when the command ends.\n\n" +
			"An end date is read from the file if it has one (certificates). Key files are off-limits to AI agents unless you say --agents; SSH keys are not, unless you say --no-agents.",
		opts: []option{{"find", "", "", "list key files in ~/.ssh and ~/Downloads, or in these folders", ""}, {"back", "", "NAME", "write the file back in plain text", "names"}, {"old", "", "", "with --back: the file before the last --replace", ""},
			{"name", "", "NAME", "what to call it", ""}, {"replace", "", "NAME", "it takes the place of this key file (not for SSH keys)", "names"}, {"for", "", "CMD,...", "commands that get its path by themselves", "commands"},
			{"agents", "", "", "AI agents may use it", ""}, {"no-agents", "", "", "off-limits to AI agents", ""}, {"remind", "", "365d", "remind you to replace it", ""},
			{"leave", "", "", "don't delete the file", ""}, {"stdin", "", "", "read passphrases from a pipe, as JSON (for the app)", ""}, oDry, oYes, oJSON},
		ex: [][2]string{{"What is lying around?", "ocluso keep --find"}, {"An Apple key from your downloads", "ocluso keep ~/Downloads/AuthKey_ABC123DEF4.p8"}, {"An SSH key", "ocluso keep ~/.ssh/id_ed25519"},
			{"Put it back", "ocluso keep --back ssh-ed25519"}}, see: "ssh, run"},
	{name: "ssh", group: gUse, short: "the SSH keys ocluso holds, and whether ssh asks it", usage: []string{"ssh [--json]", "ssh new [NAME] [--no-agents]", "ssh add NAME HOST", "ssh test NAME HOST", "ssh use NAME HOST [--instead-of FILE]", "ssh sign NAME", "ssh unadd NAME HOST --key FILE", "ssh on | off"}, takes: "new|add|test|use|sign|unadd|on|off", also: "ssh-agent ssh-keys git-ssh ssh-keygen keygen generate",
		long: "new makes a key whose private half is never a plain file. add puts its public half on a server, test signs in with it and nothing else, use names it in ~/.ssh/config, sign lets git sign commits with it. unadd takes an old key off a server. on adds a few lines to ~/.ssh/config; `ocluso keep` does that for you. They only count while ocluso is there. The agent you used before (the system's, 1Password's) is still asked as well.",
		opts: []option{{"no-agents", "", "", "with new: off-limits to AI agents", ""}, {"instead-of", "", "FILE", "with use: the old key's file, which gives way", "files"}, {"key", "", "FILE", "with unadd: the old key's file", "files"},
			{"name", "", "NAME", "with new: what to call it", ""}, {"stdin", "", "", "with new: read a passphrase for a spare copy from a pipe, as JSON (for the app)", ""}, {"batch", "", "", "with add: never ask for a password", ""}, {"dry-run", "n", "", "with use and sign: only show the changes", ""}, {"yes", "y", "", "don't ask; with off: even though ocluso holds keys", ""}, oJSON},
		ex: [][2]string{{"Which keys?", "ocluso ssh"}, {"A new key for GitHub", "ocluso ssh new github"}, {"Take one in", "ocluso keep ~/.ssh/id_ed25519"}}, see: "keep"},
	{name: "kube", group: gFiles, short: "keep the logins in your kubeconfig in ocluso", takes: "move|restore|approve|protect|unprotect|allow", also: "kubernetes kubectl k8s kubeconfig helm",
		usage: []string{"kube [--json]", "kube move [options]", "kube restore NAME", "kube protect|unprotect CONTEXT", "kube approve", "kube allow PROGRAM"},
		long:  "Without a word after it, shows your logins. move: kubectl asks ocluso from then on. restore: put one back. protect: AI agents can't use that context through ocluso. approve: a cluster got a new address or certificate. allow: one more program may ask.",
		opts:  []option{{"context", "", "NAME", "with move: only this context's login", "contexts"}, {"no-agents", "", "", "with move: off-limits to AI agents", ""}, {"no-check", "", "", "with move: don't connect to the cluster to test it", ""}, oDry, oYes, oJSON},
		ex:    [][2]string{{"What is in there?", "ocluso kube"}, {"See the plan, then move them", "ocluso kube move --dry-run"}, {"Agents stay out of production", "ocluso kube protect production"}}, see: "report"},
	{name: "dotenv", group: "", short: "which keys in this folder's .env files are still plain text", usage: []string{"dotenv [FILE...] [--json]"}, takes: "files", opts: []option{oJSON}, also: "envfiles",
		ex: [][2]string{{"This folder", "ocluso dotenv"}, {"One file", "ocluso dotenv .env.local"}}, see: "convert"},
	{name: "import", group: gFiles, short: "copy keys from .env, .npmrc or ~/.aws into ocluso",
		usage: []string{"import [FILE...] [options]"}, human: true, takes: "files", also: "load",
		long: "The files don't change, unless you add --clean: then each value that ocluso holds leaves its file, if the program that reads the file still gets it. npm's token leaves ~/.npmrc as with logins move npm: publish, whoami and the like get it, an install doesn't; ~/.aws/credentials asks ocluso, as after logins move aws; a project's .npmrc keeps ${NAME}; .env keeps ocluso://NAME, as with convert. What can't be taken out safely stays, and import says why. A copy of the file is kept with its keys blanked out.",
		opts: []option{{"only", "", "NAME,...", "only these", ""}, {"clean", "", "", "also take the imported values out of the files", ""}, oDry, oYes, oJSON},
		ex:   [][2]string{{"See what it finds", "ocluso import --dry-run"}, {"One file, one key", "ocluso import .env --only STRIPE_KEY"}, {"Move npm's token, not only copy it", "ocluso import ~/.npmrc --clean"}}, see: "convert, logins"},
	{name: "trust", group: gFiles, main: true, short: "approve the keys a project asks for",
		usage: []string{"trust [FOLDER|FILE] [--yes]", "trust --list [--json]"}, takes: "dirs", also: "approve allow",
		long: "A project's .ocluso.toml and .env are requests by whoever wrote them. Until you approve, its commands get nothing; if it asks for something else later, you are asked again.",
		opts: []option{oYes, {"list", "l", "", "what you approved", ""}, oJSON},
		ex:   [][2]string{{"Read the request, then decide", "ocluso trust"}, {"What did I approve?", "ocluso trust --list"}}, see: "untrust, project"},
	{name: "untrust", group: gFiles, short: "take an approval back", usage: []string{"untrust [FOLDER|FILE]"}, human: true, takes: "approved", also: "distrust revoke deny",
		ex: [][2]string{{"This project", "ocluso untrust"}, {"A folder that is gone", "ocluso untrust ~/old-project"}}, see: "trust"},
	{name: "project", group: gFiles, short: "say in .ocluso.toml which keys this project needs (names only)",
		usage: []string{"project init [KEY...] [options]", "project check", "project show"}, takes: "init|check|show", also: "repo",
		opts: []option{{"json", "", "", "with init: only say what was found, as JSON; nothing is written", ""}, {"commands", "", "CMD,...", "with init: only for these commands", "commands"}, {"agents-md", "", "", "with init: add a section to AGENTS.md", ""}, {"force", "f", "", "with init: replace the file", ""}},
		long: "init without names looks at the code in this folder, lists the keys it reads and asks which ones to write down. KEY is the name of a key, as in `ocluso list`; a project needs no name of its own.",
		ex:   [][2]string{{"Find the keys, then choose", "ocluso project init"}, {"Name them yourself", "ocluso project init GITHUB_TOKEN --commands tofu"}, {"What is missing here?", "ocluso project check"}}, see: "trust"},

	{name: "hacked", group: gSafety, main: true, short: "a break-in? every key, the worst first, and where to cancel it", usage: []string{"hacked [--since 2d] [--json]", "hacked --cancel [NAME...] [--dry-run]"}, takes: "names", also: "breach stolen emergency compromised leak revoke cancel",
		long: "--cancel has GitHub, GitLab, npm, Slack, Vercel, Buildkite and AWS cancel their keys at once, and checks that they are dead. For the others it shows the page. Keys replaced since the break-in are left alone. Then it names the AI tools on this computer, with where to end their logins.",
		opts: []option{{"stamp", "", "NAME=STAMP,...", "only if the key is still the one that was shown (for the app)", ""}, {"since", "", "2d", "when it may have happened", ""}, {"cancel", "", "", "cancel every key that ocluso can, or only those you name", ""}, oDry, oYes, oJSON},
		ex:   [][2]string{{"Start here", "ocluso hacked"}, {"It was this week", "ocluso hacked --since 7d"}, {"What would be cancelled?", "ocluso hacked --cancel --dry-run"}, {"Cancel them now", "ocluso hacked --cancel"}}, see: "rotate, seen"},
	{name: "logins", group: gSafety, short: "take over the logins of gh, npm, aws, docker and terraform", usage: []string{"logins [--json]", "logins move [gh|npm|aws|docker|terraform...] [--dry-run]", "logins restore|drop gh|npm|aws|docker|terraform...", "logins check aws[:PROFILE] [--delete] [--json]"}, takes: "any", human: true, also: "gh-auth npmrc credentials signin registry tofu pypirc huggingface vercel wrangler gcloud az azure claude codex gemini opencode openclaw hermes",
		long: "Those logins lie where any program can take them: a file, or `gh auth token`. After `move`, gh and npm get theirs when you run them, git, docker and terraform ask ocluso, and AWS tools get a temporary key. `restore` undoes it; `drop` deletes the login. For one registry, host or profile: docker:ghcr.io, aws:dev. The logins of hf, pypi, vercel, wrangler, gcloud, az and AI tools such as Claude Code and opencode can't be moved; the list says why, and what is better. `check aws` asks AWS about each key in ~/.aws/credentials (sts:GetCallerIdentity, which changes nothing), and only then: which still work, which AWS refuses, and which couldn't be checked. It offers to delete the profiles of keys AWS refuses, and keeps a copy of the file without its keys.",
		opts: []option{oDry, oYes, oJSON, {"delete", "", "", "check: delete the profiles of keys AWS refuses, without asking", ""}},
		ex:   [][2]string{{"What is there?", "ocluso logins"}, {"What would change?", "ocluso logins move --dry-run"}, {"Only GitHub", "ocluso logins move gh"}, {"Try one AWS profile first", "ocluso logins move aws:dev"}, {"Which AWS keys still work?", "ocluso logins check aws"}, {"Undo", "ocluso logins restore gh"}}, see: "report, hacked"},
	{name: "rules", group: gSafety, short: "what a key may do: reads pass, secrets ask", usage: []string{"rules [explain [NAME]] [--json]", "rules init", "rules test [-t NAME] [--agent NAME] [--ssh] [--nobody] -- COMMAND [ARGS...]", "rules test --replay 7d [--file PATH|- | --proposal ID] [-t NAME] [--json]", "rules apply", "rules lock [--off]", "rules report [--days 7] [--json]", "rules suggest [--days 30] [--json]", "rules propose [--why TEXT] [--replaces N | --remove N] < RULE", "rules proposals [--json]", "rules accept ID", "rules decline ID", "rules undo ID"}, takes: "explain init test apply lock report suggest propose proposals accept decline undo", also: "policy permissions acl allow deny",
		long: "Rules in ~/.config/ocluso/rules.toml sort each command into read, write or admin (secrets, releases, workflows, permissions, deletes) and say what happens: allow, notify (allowed, with an alert), touch-id for a while, touch-id each time, approve or deny. The strictest matching rule wins; AI agents, one agent, SSH and commands with nobody at the Mac can have stricter ones. [[rule]] tables add conditions: keys, class, command, who (agents, one agent's name such as codex, people, ssh, or nobody: started by launchd or cron, with no terminal and no app behind it), folder, when (weekends, \"Mon-Fri 08:00-19:00\", a date range, outside …; in the Mac's own time zone, never TZ), and rate (\"5 repos / 10m\", with then = \"pause\" to pause the agent's conversation). A refusal names the rule and says when the key opens again; an approval for a while lasts for that terminal or conversation, key and class, and ends early where a time rule closes it. ocluso knows gh and git; for other programs every action is unknown. A rule or a table with enabled = false is off: it stays in the file and counts for nothing (a table's switch turns off those under it too). `rules --json` lists every rule with its place in the file. `rules apply` shows the changes and signs them with Touch ID; after that, a change to the file counts only where it is stricter until it is applied. `rules lock` pins the signing key in a root-owned file (admin password), so deleting the rules makes every action ask. With watch = true nothing is asked or refused: `rules report` says how often it would have been. `rules suggest` drafts rules from what keys were used for. AI agents never edit rules: they propose (`rules propose` with a [[rule]] on standard input, or the MCP tool propose_rule). ocluso writes the rule again in its own words; one that holds only for agents and names keys or a folder is added at once (tagged as added by an agent; `rules undo ID`), anything else waits for `rules accept ID`, with Touch ID. At most 3 proposals per conversation an hour.",
		opts: []option{{"key", "t", "NAME", "test one key (default: every key with rules)", "tokens"}, {"agent", "", "NAME", "test as this AI agent", ""}, {"ssh", "", "", "test as if over SSH", ""}, {"nobody", "", "", "test as if started with nobody at the Mac", ""}, {"days", "", "N", "report on the last N days (default 7; suggest: 30)", ""}, oJSON, {"force", "", "", "init: start again from the example", ""}, {"off", "", "", "lock: remove the lock (admin password)", ""}, {"why", "", "TEXT", "propose: your explanation, shown apart as yours", ""}, {"replaces", "", "N", "propose: in place of [[rule]] N", ""}, {"remove", "", "N", "propose: remove [[rule]] N", ""}, {"replay", "", "7d", "test: run the rules over the log of the last 7d, 36h or 30 (days), and say what they would have done", ""}, {"file", "", "PATH", "test --replay: these rules, or one [[rule]], instead of rules.toml (- reads standard input)", ""}, {"proposal", "", "ID", "test --replay: an agent's proposal", ""}},
		ex:   [][2]string{{"Start", "ocluso rules init"}, {"What would happen?", "ocluso rules test -- gh secret set DEPLOY_KEY"}, {"As an AI agent", "ocluso rules test --agent claude-code -- git push origin main"}, {"How often would it ask?", "ocluso rules report"}, {"What would a new rule have done last week?", "ocluso rules test --replay 7d --file draft.toml"}, {"Draft rules from the log", "ocluso rules suggest"}, {"Which rules cover a key?", "ocluso rules explain GITHUB_TOKEN"}, {"Sign them", "ocluso rules apply"}}, see: "lock, protect, pause"},
	{name: "lock", group: gSafety, short: "ask for Touch ID once an hour in a folder; close what is open", usage: []string{"lock", "lock FOLDER [--every 1h]", "lock FOLDER --off", "lock FOLDER --agents [--off]", "lock --scratch --agents [--off]", "lock --session ID", "lock --list [--json]"}, takes: "dirs", also: "unlock timeout session sudo lock-now",
		long: "In a folder you choose, every key used there asks for Touch ID, once per window for each terminal or AI agent conversation. The window ends after --every (default 1h, up to 12h), when the screen locks or the Mac sleeps, or with `ocluso lock`. --session closes only the windows of one AI agent conversation (its id is in `lock --list`); they also close when the conversation ends, where ocluso can tell: Claude Code says so, and any agent's end when the agent quits. A Touch ID key can do the same on its own: ocluso edit NAME --every 15m. While a window is open, a program running as you can get its keys as that terminal or agent would. With --agents, AI agents in the folder and its subfolders ask for Touch ID at every use of a key, and no approval lasts; you in a terminal are not asked. --scratch --agents does the same in scratch folders (/tmp, /var/folders and agents' scratch space). Choosing folders is for people, and turning --agents off takes Touch ID; anyone may close windows.",
		opts: []option{{"every", "", "15m|1h", "how long one approval lasts, up to 12h (default 1h)", ""}, {"off", "", "", "the folder's keys stop asking", ""}, {"agents", "", "", "only AI agents ask, at every use", ""}, {"scratch", "", "", "with --agents: in scratch folders (/tmp, /var/folders, agents' scratch space)", ""}, {"list", "", "", "what asks, and what is open now", ""}, {"session", "", "ID", "close only this AI agent conversation's windows", ""}, oJSON},
		ex:   [][2]string{{"Ask once an hour in a project", "ocluso lock ~/client-repo --every 1h"}, {"Agents ask each time in scratch folders", "ocluso lock --scratch --agents"}, {"Agents ask each time in a project", "ocluso lock ~/client-repo --agents"}, {"Close everything now", "ocluso lock"}, {"Close one conversation's", "ocluso lock --session ID"}, {"What is open?", "ocluso lock --list"}, {"One key, every 15 minutes", "ocluso edit PROD_DB_URL --touch-id --every 15m"}}, see: "protect, edit"},
	{name: "pause", group: gSafety, short: "stop giving keys to one agent conversation, or to all agents", usage: []string{"pause --session ID", "pause --agents", "pause --list [--json]"}, also: "stop halt freeze runaway loop kill-switch",
		long: "A paused agent gets no key: shims, `ocluso run`, MCP, git, AWS, Kubernetes, SSH and the broker refuse it, and the log says `paused`. --session pauses one conversation, by the session id in `ocluso log --json`. --agents pauses every agent, also conversations that start later, until you resume them. Terminals keep working. AI agents may pause; resuming is for you.",
		opts: []option{{"session", "", "ID", "one agent conversation, by its session id", ""}, {"agents", "", "", "all AI agents, new conversations too", ""}, {"list", "", "", "what is paused", ""}, oJSON},
		ex:   [][2]string{{"Stop a runaway conversation", "ocluso pause --session 4f0c2a9e-7b1d"}, {"Stop all agents", "ocluso pause --agents"}, {"What is paused?", "ocluso pause --list"}}, see: "resume, lock, log"},
	{name: "decoy", group: gSafety, short: "fake keys that tell you when something uses them", usage: []string{"decoy [list] [--json]", "decoy plant [projects|history|aws|files|keychain...] [--in DIR]... [--dry-run] [--yes]", "decoy remove PLACE...|--all [--dry-run] [--json]", "decoy test"}, takes: "plant list remove test", human: true, also: "canary honeytoken honeypot trap tripwire bait",
		long: "Off until you plant them. Decoys look like real keys (Stripe, GitHub, AWS, Anthropic, OpenAI) and work nowhere. ocluso puts them where malware and nosy AI agents look first: a .env.backup in a project, only if git ignores it and never under a name a framework loads; one line at the end of your zsh or bash history; and, when you name them, a [prod-admin-old] profile in ~/.aws/credentials or api-keys-old.txt on the Desktop or in Documents, or two old-looking keys in the keychain, next to the ones ocluso keeps there. plant shows every file and line first. ocluso keeps only a hash of each value. When a decoy is used in a command, a request to an AI provider, a commit or a command's output, or an agent opens a decoy file and then searches for keys, ocluso refuses it, logs `decoy`, alerts you and pauses that agent's conversation (resume it with one click, or ocluso resume). An agent only opening the file is logged quietly. Your own terminal is not watched. remove takes out exactly what was put in; a file that changed since is left alone and named.",
		opts: []option{{"in", "", "DIR,...", "plant: these project folders (default: this one and the projects you trusted)", "dirs"}, {"all", "", "", "remove: every decoy", ""}, oDry, oYes, oJSON},
		ex:   [][2]string{{"See what would be planted", "ocluso decoy plant --dry-run"}, {"Plant the usual two", "ocluso decoy plant"}, {"Only in one project", "ocluso decoy plant projects --in ~/shop"}, {"What is planted, and touched?", "ocluso decoy list"}, {"Try an alert", "ocluso decoy test"}, {"Take them all out", "ocluso decoy remove --all"}}, see: "pause, alerts, guard-ai"},
	{name: "resume", group: gSafety, short: "give paused agents their keys again", usage: []string{"resume --session ID", "resume --agents", "resume --all"}, human: true, also: "unpause continue",
		long: "--agents ends the pause of all agents; conversations paused one by one stay paused. --all ends every pause. Not for AI agents: they can't unpause themselves.",
		opts: []option{{"session", "", "ID", "one agent conversation, by its session id", ""}, {"agents", "", "", "all AI agents", ""}, {"all", "", "", "every pause", ""}},
		ex:   [][2]string{{"One conversation", "ocluso resume --session 4f0c2a9e-7b1d"}, {"All agents", "ocluso resume --agents"}}, see: "pause"},
	{name: "lockdown", group: gSafety, short: "make ocluso an AI agent's only way to a key, and prove it", usage: []string{"lockdown [status] [--json]", "lockdown AGENT [--dry-run] [--yes] [--json]", "lockdown test AGENT [--wait 10m] [--json]", "lockdown off AGENT [--yes]", "lockdown probe AGENT CODE"}, takes: "claude|codex|status|test|off|probe", also: "sandbox lock-down contain jail isolate",
		long: "Turns on the agent's own sandbox, with settings the agent really has: for Claude Code, sandbox.* in ~/.claude/settings.json; for Codex, a permission profile (" + "ocluso-locked" + ") in ~/.codex/config.toml with approval_policy = \"never\". Its commands then can't read your keychain or ocluso's folder (only the shims and the list of key names), can't change the agent's settings, can't ask to run outside the sandbox, don't run if the sandbox can't start, and can open no local socket but ocluso's. `lockdown test` proves it from inside: Codex's own `codex sandbox` runs the probe; Claude Code is asked to run it once. A probe never run is Not tested, never Locked; its code works once. Ocluso checks the settings again at each session start and every minute while the app runs: a loosened setting makes the agent Not locked, with an alert, and keys marked --locked-agents (ocluso edit NAME --locked-agents) stop for it at once until the test passes again. Other agents aren't offered lock down until ocluso has checked their sandbox. Claude Code's docs say its sandbox isn't a full security boundary; a container is stronger. Locking, testing and unlocking are for you, not agents.",
		opts: []option{oJSON, oYes, oDry, {"wait", "", "10m", "with test: how long to wait for the probe (up to 1h)", ""}},
		ex:   [][2]string{{"Which agents are locked?", "ocluso lockdown"}, {"Lock down Claude Code", "ocluso lockdown claude"}, {"Test it", "ocluso lockdown test claude"}, {"A key only locked agents get", "ocluso edit DEPLOY_KEY --locked-agents"}, {"Undo it", "ocluso lockdown off claude"}}, see: "pause, level, edit"},
	{name: "protect", group: gSafety, short: "make production, admin and pushing GitHub keys ask before use", usage: []string{"protect [NAME...] [--dry-run] [--yes]", "protect --json"}, takes: "names", human: true, also: "secure sensitive guard-key",
		long: "Touch ID where this Mac has it. Otherwise a stand-in, if the provider allows one, or else off-limits to AI agents. Keys typed into `ocluso add` get this by themselves; --no-touch-id or --agents there says no. GitHub keys that can push stay where they are and ask only before a push or other change (--ask-to-push); gh's login goes behind Touch ID once an hour. A fine-grained key that can't push: ocluso edit NAME --read-only.",
		opts: []option{oDry, oYes, {"json", "", "", "only list them, as JSON", ""}},
		ex:   [][2]string{{"Which keys need it?", "ocluso protect --dry-run"}, {"Protect one yourself", "ocluso protect STRIPE_KEY"}}, see: "edit, hacked"},
	{name: "holder", group: gSafety, short: "keep keys Sealed in the signed app (preview)",
		usage: []string{"holder [status|list] [--json]", "holder move NAME --host HOST... [--method METHOD]... [--path PATH]... [--header NAME] [--git-user USER] [--agents] [--touch-id] [--raw TOOL...] [--test URL] [--json]", "holder back NAME", "holder policy NAME [--host HOST]... [--method METHOD...|--any-method] [--path PATH...|--any-path] [--agents|--no-agents] [--touch-id|--no-touch-id] [--raw TOOL...|--no-raw]"},
		takes: "names", human: true, also: "vault holder keep-out",
		long: "The key holder runs inside Ocluso.app and keeps keys in a keychain of its own, where only it can read them: no other program running as you can, `security` included. It adds a key to requests for the key's allowed hosts, and signs with SSH keys, and hands no key out. A tool that needs the key itself, such as terraform, is refused, unless you name it for that key with --raw: then it gets the key, with your Touch ID each time. Moving a key in, back, and changing where it may go are for you, not agents; moving back and changing ask for Touch ID. Turn the holder on in Ocluso → Settings → Access. Details: docs/HOLDER.md",
		opts: []option{{"host", "", "HOST,...", "where the key may be sent", ""},
			{"method", "", "METHOD,...", "only these HTTP methods, at every host: GET,HEAD makes the key read-only (a git push counts as POST)", ""}, {"any-method", "", "", "policy: every method again", ""},
			{"path", "", "PATH,...", "only under these paths, at every host: /repos/OWNER/* (* is any one part)", ""}, {"any-path", "", "", "policy: every path again", ""},
			{"header", "", "NAME", "send the key in this header, not Authorization: Bearer", ""}, {"git-user", "", "USER", "the user name git sends with it", ""},
			{"agents", "", "", "AI agents may use it", ""}, {"no-agents", "", "", "only people may use it", ""}, {"touch-id", "", "", "Touch ID for every signature (SSH keys)", ""}, {"no-touch-id", "", "", "no Touch ID for each signature", ""},
			{"raw", "", "TOOL,...", "these tools can have the key itself, with Touch ID each time: terraform,tofu", ""}, {"no-raw", "", "", "policy: no tool can have the key itself", ""},
			{"test", "", "URL", "move: send a GET here with the key first, and move it only if the answer is 2xx", ""}, oJSON},
		ex: [][2]string{{"Is it running?", "ocluso holder"}, {"Move a GitHub token in", "ocluso holder move GITHUB_TOKEN --host api.github.com --host github.com"}, {"Only if the key works there", "ocluso holder move GITHUB_TOKEN --host api.github.com --test https://api.github.com/user"}, {"Make it read-only", "ocluso holder policy GITHUB_TOKEN --method GET,HEAD"}, {"Let terraform have the key itself", "ocluso holder policy GITHUB_TOKEN --raw terraform,tofu"}, {"And back", "ocluso holder back GITHUB_TOKEN"}}, see: "level, broker"},
	{name: "level", group: gSafety, short: "how careful ocluso is with each key, and what it could be", usage: []string{"level [NAME...] [--json]", "level --floor standard|ask|never-handed-out|sealed|vault"}, takes: "names", also: "levels careful security-level floor vault",
		long: "Five levels. Standard: shims hand a key to the commands it is for. Ask: Touch ID before use. Never handed out: programs get a stand-in or a key that ends within the hour. Sealed: the key holder in the app keeps it, where other programs can't read it. Vault: the broker holds it under its own macOS user. A key is at the highest of its own level, the floor for all keys, and what its settings give (--touch-id is Ask, --stand-in and --short-lived are Never handed out). Where a level has no way to work for a key, the key falls back to Ask, and this says why. New keys start at the floor. Anyone may raise a level or the floor; lowering is for you, takes Touch ID from Ask up, and is logged.",
		opts: []option{{"floor", "", "LEVEL", "every key is at least this", "levels"}, oJSON},
		ex:   [][2]string{{"Where is each key?", "ocluso level"}, {"Every key asks for Touch ID", "ocluso level --floor ask"}, {"One key", "ocluso edit STRIPE_KEY --level never-handed-out"}}, see: "edit, protect, lock"},
	{name: "notify", group: gSafety, short: "what the Mac app tells you about, and when a switch went off", usage: []string{"notify [--json]", "notify alerts|plain|downloads|projects on|off"}, takes: "alerts|plain|downloads|projects|on|off", also: "notifications switches silence mute",
		long: "The Mac app's safety switches: alerts (a new program or agent uses a key, or a request is refused), plain (a key appears in plain text), downloads (a key file lands in Downloads) and projects (a project is made, approved or withdrawn outside the app). They live in ocluso's settings, not the app's preferences, so an agent can't switch them off: AI agents can't change them here, turning one off takes Touch ID where the Mac has it, and each change is logged with what made it. A switch that is off shows when and by what, in the app and here.",
		opts: []option{oJSON, {"from-app", "", "SWITCH=on|off,...", "carry the app's old preferences over, once (the app does this)", ""}},
		ex:   [][2]string{{"Which are on?", "ocluso notify"}, {"Turn plain-text alerts back on", "ocluso notify plain on"}}, see: "alerts, log"},
	{name: "updates", group: gSafety, short: "whether ocluso tells you about a new version", usage: []string{"updates [on|off]"}, takes: "on|off", human: true, also: "update upgrade new-version release latest outdated",
		long: "Once a day, after a command you typed, ocluso asks GitHub for the number of the latest release, in the background. If yours is older, it says so once a day in your terminal, with the command that updates it, and the Mac app shows it too. It sends nothing about you, your keys or this computer, and never downloads or installs anything. Shims, scripts, CI and AI agents neither ask nor see it. OCLUSO_NO_UPDATE_CHECK=1 turns it off for a whole computer.",
		ex:   [][2]string{{"Is there a newer one?", "ocluso updates"}, {"Don't look for new versions", "ocluso updates off"}}, see: "notify, doctor"},
	{name: "remote", group: gSafety, short: "what keys get in a session that came in over SSH", usage: []string{"remote [--json]", "remote alert|refuse"}, takes: "alert|refuse", also: "ssh-session remote-login sshd tmux",
		long: "A command typed in an SSH session (seen from the programs behind it: sshd, mosh, or tmux and screen with a client attached over SSH; SSH_CONNECTION only ever adds) gets keys as at the Mac, with an alert: at most one a day for each key and address. Touch ID keys are refused there. A key marked with `ocluso edit NAME --remote` is handed out without an alert, one marked --no-remote is refused. `remote refuse` refuses every key without a mark. Letting keys out (--remote, remote alert) can't be done from an SSH session, and asks for Touch ID at the Mac where it can.",
		opts: []option{oJSON},
		ex:   [][2]string{{"What does each key get?", "ocluso remote"}, {"Refuse keys over SSH", "ocluso remote refuse"}, {"My own ssh, quietly, for one key", "ocluso edit GITHUB_TOKEN --remote"}}, see: "edit, alerts"},
	{name: "sign-in-app", group: gSafety, short: "the app that GitHub and GitLab sign-ins go through", usage: []string{"sign-in-app [--json]", "sign-in-app github CLIENT_ID [--name APP] [--host URL]", "sign-in-app gitlab APPLICATION_ID [--host URL]", "sign-in-app github|gitlab --remove [--host URL]"}, takes: "github|gitlab", human: true, also: "oauth github-app gitlab-oauth device-flow client-id",
		long: "With an app to sign in through, `ocluso edit NAME --short-lived` swaps a GitHub or GitLab token for a sign-in: you sign in once in the browser (the device flow, which needs no client secret), ocluso keeps what it gave, and commands get keys that end by themselves, after 8 hours (GitHub) or 2 hours (GitLab). This names the app: a GitHub App with Enable Device Flow ticked and user tokens that expire, or a GitLab application that is not confidential, with the rights your tokens have. For GitHub Enterprise Server or your own GitLab, --host is its address. Keys signed in before keep their app. A client ID is no secret. Changing it can't be done by AI agents.",
		opts: []option{oJSON, {"name", "", "APP", "the GitHub App's name in its address, github.com/apps/APP: to say where to install it", ""}, {"host", "", "URL", "GitHub Enterprise Server's or your GitLab's address", ""}, {"remove", "", "", "go back to ocluso's own app", ""}},
		ex:   [][2]string{{"Which apps?", "ocluso sign-in-app"}, {"Your own GitLab", "ocluso sign-in-app gitlab 8f3c... --host https://gitlab.example.com"}}, see: "edit --short-lived"},
	{name: "formats", group: gSafety, short: "key formats your company or you added to the ones ocluso knows", usage: []string{"formats [--json]", "formats test FILE... [--all] [--json]"}, takes: "test", also: "gitleaks patterns regex detectors custom company",
		long: "A key in one of these formats counts like one ocluso knows: commit-check stops it, report and cleanup find it, and it is masked where ocluso masks keys. Your company adds them to its policy file (key_formats); you add them to rules.toml as [[format]]. Both have the shape of a Gitleaks rule: id, description, regex, and if you like keywords, entropy and secretGroup. Every key must start with fixed text of at least 3 characters: the regex's start, or prefix. Yours only add, so they count without ocluso rules apply. One with your company's id is not used. `test` shows where they find keys in files, never a key in full; with --all, the formats ocluso knows too. It exits 1 if it finds none.",
		opts: []option{{"all", "", "", "test: also the formats ocluso knows", ""}, oJSON},
		ex:   [][2]string{{"Which are there?", "ocluso formats"}, {"Does my format find this key?", "ocluso formats test config/deploy.yaml"}, {"And every other key?", "ocluso formats test . --all"}}, see: "policy, rules, commit-check"},
	{name: "policy", group: gSafety, short: "rules your company set on this machine, if any", usage: []string{"policy [--json]"}, opts: []option{oJSON}, also: "rules company mdm",
		ex: [][2]string{{"Why was something refused?", "ocluso policy"}, {"For a script", "ocluso policy --json"}}, see: "run --stand-in"},
	{name: "alerts", group: gSafety, short: "did something new use a key, or was anything refused?", usage: []string{"alerts [--all] [--json]", "alerts ok [ID...]", "alerts ok --group ID", "alerts ask [ID] [--group] [--show]", "alerts cloud [ID]", "alerts allowed [--remove ID]"}, takes: "any", human: true, also: "notifications unknown strange",
		long: "A program or agent that uses a key for the first time, requests that were refused, a program that isn't ocluso asking for a Touch ID key, and a guard hook, shim or shell line that went or changed without ocluso. The Mac app notifies you. Ocluso learns for three days before something new is news, except what a package install or a program in a temporary folder starts. `ask` starts Claude Code for its opinion on the newest alert, or on ID. Claude gets the address, the command, the folder and what else used keys around then, never a key; it can search the web and nothing else. `cloud` needs no AI: it looks whether your own Azure, AWS or Google Cloud account has the cluster in the alert, with az, aws or gcloud as you are signed in there. New hosts of one program with one key at one company show as one group. `ok --group` answers the whole group, and for a company Ocluso knows (AWS, Google, Azure, the providers of `ocluso providers`), that program with that key may reach its own services from now on without an alert. Names its customers pick, such as buckets, still get one. `allowed` lists those answers; --remove takes one back. `ask --group` gets Claude's word on each host of a group.",
		opts: []option{{"all", "a", "", "also the ones you have seen", ""}, {"group", "", "", "with ok or ask: every new host of that program with that key at that company", ""}, {"show", "", "", "with ask: print what Claude would get, and send nothing", ""}, {"remove", "", "ID", "with allowed: take that answer back", ""}, oJSON},
		ex:   [][2]string{{"Anything new?", "ocluso alerts"}, {"That was all me", "ocluso alerts ok"}, {"What does Claude make of it?", "ocluso alerts ask"}, {"Is that cluster in my account?", "ocluso alerts cloud"}, {"All those AWS hosts were tofu", "ocluso alerts ok --group ID"}}, see: "log, hacked"},
	{name: "log", aliases: []string{"logs", "audit"}, group: gSafety, main: true, short: "who used which key, when, for what", usage: []string{"log [NAME] [options]", "log --to [URL | off] [options]", "log --leaked"}, takes: "any", also: "history activity events trail",
		long: "The log stays on this machine unless you, or your company's policy, send a copy somewhere with --to. Alone, --to shows whether that is on.",
		opts: []option{{"since", "", "24h", "only the last 24h, 7d, ...", "1h|24h|7d|30d"}, {"agents", "", "", "only AI agents", ""}, {"event", "", "KIND", "only this kind", "access|denied|failed|check|copy|send|add|rotate|cancel|edit|remove|setup|trust|gateway|log-to|approval"},
			{"limit", "n", "50", "how many", ""}, {"follow", "f", "", "keep showing new ones", ""}, {"verify", "", "", "was anything removed? compares with the system log's copy", ""}, {"token", "t", "NAME", "same as NAME", "names"},
			{"session", "", "ID", "only this conversation of an AI agent", ""}, {"id", "", "ID", "one use of a key, from start to end (the last column)", ""}, {"leaked", "", "", "paste a leaked key: its fingerprint, and who used it here", ""},
			{"trace", "", "REF", "what happened, why it was stopped or let through, and what came of it (the ref is the last column)", ""},
			{"earlier-yes", "", "", "only uses nobody was asked about, because a yes you gave before still covered them", ""},
			{"to", "", "[=URL]", "send a copy to https://..., syslog+tls://..., or splunk, datadog, loki, elastic or otlp+https://...; off: stop; alone: show", ""}, {"level", "", "LEVEL", "with --to: names, full (program and folder too) or trace (also who, where, which session and key)", "names|full|trace"},
			{"preview", "", "", "with --to: print exactly what would be sent", ""}, {"send", "", "", "with --to: send what is waiting now", ""}, {"stdin", "", "", "with --to or --leaked: read the token or key from a pipe", ""},
			{"ca-file", "", "FILE", "with --to: the company's own certificates", "files"}, {"yes", "y", "", "with --to: don't ask", ""}, oJSON},
		ex: [][2]string{{"Send a copy to your company's collector", "ocluso log --to https://logs.example.com/ocluso"}, {"Or to Splunk", "ocluso log --to splunk+https://splunk.example.com:8088"}, {"One key, last week", "ocluso log GITHUB_TOKEN --since 7d"}, {"What was an agent refused?", "ocluso log --agents --event denied"}, {"What went through while you were away?", "ocluso log --earlier-yes --since 24h"}, {"Why, and was it let through later?", "ocluso log --trace REF"}, {"A key turned up somewhere. Who used it?", "ocluso log --leaked"}}, see: "where, seen"},
	{name: "agents", group: gSafety, short: "the AI tools that use your keys, and one ocluso doesn't know", takes: "add|remove", also: "ai tools grok unknown agent recognise detect",
		usage: []string{"agents [--json]", "agents add PROGRAM [--name NAME]", "agents remove PROGRAM"},
		long:  "ocluso recognises AI tools by what they set for their commands (such as AI_AGENT) or by their program. One it doesn't know, and that sets nothing, counts as you: its uses are logged as yours, and what is off-limits to agents is open to it. add names such a program or app; its uses are its own from then on. To find the program behind a use: ocluso log --trace REF, started by.",
		opts:  []option{{"name", "", "NAME", "with add: what to call it", ""}, oJSON},
		ex:    [][2]string{{"Who are they?", "ocluso agents"}, {"One that is missing", "ocluso agents add mytool"}, {"An app", "ocluso agents add \"My Helper\""}}, see: "log, lockdown"},
	{name: "where", group: gSafety, short: "which folders, commands and MCP servers use each key", usage: []string{"where [NAME...] [--json]"}, takes: "names", opts: []option{oJSON}, also: "usage used-by find",
		ex: [][2]string{{"Every key", "ocluso where"}, {"Before replacing one", "ocluso where GITHUB_TOKEN"}}, see: "impact, log"},
	{name: "impact", group: gSafety, short: "what replacing a key touches, and the steps", usage: []string{"impact NAME [--json]"}, takes: "names", opts: []option{oJSON}, also: "rotation-plan blast-radius",
		long: "Folders that were told to use it or were seen using it, its copies elsewhere, and how to replace it. Only what ocluso knows: other uses are possible.",
		ex:   [][2]string{{"Before replacing a key", "ocluso impact GITHUB_TOKEN"}, {"For a script", "ocluso impact GITHUB_TOKEN --json"}}, see: "where, rotate"},
	{name: "review", group: gSafety, short: "the monthly look at approvals, keys and agents left unused", usage: []string{"review [--all] [--json]", "review --keep ID...", "review --done"}, also: "tidy monthly unused stale cleanup-access",
		long: "Approvals and keys nothing used for 30 days, approvals for folders that are gone, Touch ID windows still open, agents that get keys in temporary folders without asking, and connected agents not used for 30 days that can still get a key. Each says why and gives the command that tidies it. --keep leaves one out for 90 days; --done says you are through, and the next review is a month later. It reads names, dates and the log, never a key. Looking is for anyone; --keep and --done are for you.",
		opts: []option{{"all", "a", "", "also what you kept", ""}, {"keep", "", "ID,...", "it's fine: leave it out of the review for 90 days", ""}, {"done", "", "", "you are through; the next review is a month from now", ""}, oJSON},
		ex:   [][2]string{{"What is left open?", "ocluso review"}, {"That one is fine", "ocluso review --keep key-1a2b3c4d"}, {"Through for this month", "ocluso review --done"}}, see: "untrust, rm, lock, teardown"},
	{name: "commit-check", group: gSafety, main: true, short: "stop a git commit that contains a key", usage: []string{"commit-check [--quiet] [--json]", "commit-check --install | --remove"}, also: "precommit pre-commit git scan-git commit",
		long: "Looks at what is staged. Exit code: 0 fine, 1 a key was found, 2 could not check. A possible key, such as a password in a command, is a warning and exits 0.",
		opts: []option{{"install", "", "", "check every commit in this repository", ""}, {"remove", "", "", "stop doing that", ""}, {"quiet", "q", "", "say nothing if all is well", ""}, oJSON},
		ex:   [][2]string{{"Every commit here", "ocluso commit-check --install"}, {"What is staged now", "ocluso commit-check"}}},
	{name: "running", group: gSafety, short: "programs and containers holding keys ocluso didn't give them", usage: []string{"running [--json]"}, opts: []option{oJSON}, also: "processes ps containers docker env holders",
		long: "Programs of yours started with a variable named like a stored key or plainly a secret, and Docker containers, running or stopped, with one in their settings. ocluso marks what it starts, but anyone can copy that mark, so a program counts as ocluso's only if the log shows a live ocluso process above it handing out those keys before it started. A .env in a program's folder is counted too. A program that has a reference (ocluso://NAME) where a key should be was started without ocluso, by an IDE or direnv: it is listed apart and not counted. Each comes with the command that fixes it. Names only, never values, and it changes nothing. Not seen: keys a program read from a file, keys a terminal exported after it started, other users' and system programs, and containers while Docker isn't running.",
		ex:   [][2]string{{"What holds a key now?", "ocluso running"}, {"For a script", "ocluso running --json"}}, see: "cleanup, report, unset"},
	{name: "seen", group: gSafety, short: "did an AI agent already see a key? searches saved conversations", usage: []string{"seen [NAME...] [--json]"}, human: true, takes: "names", opts: []option{oJSON}, also: "conversations chats",
		ex: [][2]string{{"All keys", "ocluso seen"}, {"One key", "ocluso seen OPENAI_API_KEY"}}, see: "rotate"},
	{name: "view", group: gSafety, short: "read a settings file with its keys blanked out", usage: []string{"view FILE [--server NAME] [--changes] [--json]"}, human: true, takes: "files",
		long: "Shows .env files, shell startup files, and settings in JSON, TOML or YAML. Anything that may be a key is shown as dots.",
		opts: []option{{"server", "", "NAME", "only this MCP server's lines", ""}, {"folder", "", "DIR", "with --server: the folder it was added for in ~/.claude.json", "files"}, {"changes", "", "", "what ocluso changed in the file", ""}, oJSON}, also: "show cat file diff before after",
		ex: [][2]string{{"A .env file", "ocluso view .env"}, {"One server", "ocluso view ~/.codex/config.toml --server github"}, {"What moving a key changed", "ocluso view ~/.cursor/mcp.json --changes"}}, see: "integrations, convert"},
	{name: "scan-rc", group: "", short: "keys still set in your shell files (changes nothing)", usage: []string{"scan-rc [--json]"}, opts: []option{oJSON, {"no-compare", "", "", "don't compare them with your stored keys", ""}}, also: "scan scanrc",
		ex: [][2]string{{"Look", "ocluso scan-rc"}, {"Then take them out", "ocluso cleanup"}}, see: "cleanup"},
	{name: "cleanup", group: gSafety, short: "take keys out of shell files, history and Claude Code's settings", usage: []string{"cleanup [FILE:LINE...] [options]", "cleanup --typed [HISTORY-FILE]"}, human: true, takes: "files", opts: []option{{"typed", "", "", "delete the commands in your shell history that hold a key, also one ocluso doesn't store", ""}, oDry, oYes, {"json", "", "", "print JSON (with --dry-run or --yes)", ""}}, also: "clean purge scrub",
		ex: [][2]string{{"See what would go", "ocluso cleanup --dry-run"}, {"Just one line", "ocluso cleanup ~/.zshrc:19"}, {"Which commands hold a key?", "ocluso cleanup --typed --dry-run"}}, see: "report, unset"},
	{name: "unset", group: gSafety, short: "unset a key's variable in every open terminal", usage: []string{"unset NAME..."}, human: true, takes: "names", also: "unexport forget",
		long: "For a key you exported by hand. zsh and bash do it at their next prompt. The key stays in ocluso.",
		ex:   [][2]string{{"One key", "ocluso unset GITHUB_TOKEN"}, {"Several", "ocluso unset GITHUB_TOKEN OPENAI_API_KEY"}}, see: "cleanup, rotate"},
	{name: "changes", group: gSafety, short: "was ocluso's own setup changed behind its back?", usage: []string{"changes [--json]", "changes accept"}, takes: "accept", human: true,
		long: "ocluso keeps a record of the settings that protect your keys: who may have each key, its level, the app's alerts, the AI tools and programs and repositories you approved. A change to those files that ocluso didn't make doesn't count, and you are told once. With the signed Touch ID helper the record has a check value no other program can make; without it, a checksum only.",
		opts: []option{oJSON},
		ex:   [][2]string{{"What was changed outside ocluso", "ocluso changes"}, {"Make the files as they are count", "ocluso changes accept"}}, see: "doctor, alerts", also: "tamper tampered record seal integrity"},
	{name: "guard", group: gSafety, short: "would an AI agent be stopped from running this?", usage: []string{"guard -- 'COMMAND'", "guard --path FILE"}, takes: "any", nested: true,
		opts: []option{{"path", "", "FILE", "would it be stopped from reading this file?", "files"}, oJSON},
		ex:   [][2]string{{"A command", "ocluso guard -- 'echo $GITHUB_TOKEN'"}, {"A file", "ocluso guard --path ~/.zshrc"}}},

	{name: "setup", group: gAgents, short: "connect your shell and AI tools", usage: []string{"setup [options]", "setup --status"}, also: "connect integrate configure-shell",
		long: "Lists the files it would change and asks first. At that question you can also leave your terminal as it is: then only your AI tools are connected, and in your terminal you start what needs a key with `ocluso run`. Undo: ocluso teardown",
		opts: []option{oDry, {"diff", "d", "", "show every changed line", ""}, oYes, {"only", "", "TOOL,...", "only these", "tools"}, {"agents-only", "", "", "your AI tools, and not your terminal: your shell file stays as it is", ""}, {"status", "", "", "what is connected", ""}, oJSON, {"bin", "", "PATH", "the ocluso those tools should start", "files"}},
		ex:   [][2]string{{"See it first", "ocluso setup --dry-run --diff"}, {"Only Claude Code", "ocluso setup --only claude"}, {"Your AI tools, not your terminal", "ocluso setup --agents-only"}}, see: "integrations, mcp add, teardown"},
	{name: "teardown", aliases: []string{"unsetup"}, group: gAgents, short: "undo everything setup did; your keys stay", usage: []string{"teardown [options]"}, also: "disconnect undo",
		opts: []option{oDry, {"diff", "d", "", "show every changed line", ""}, oYes, {"only", "", "TOOL,...", "only these", "tools"}, {"status", "", "", "what is connected", ""}, oJSON, {"bin", "", "PATH", "same as for setup", "files"}},
		ex:   [][2]string{{"See it first", "ocluso teardown --dry-run"}, {"Only one tool", "ocluso teardown --only cursor"}, {"Undo everything", "ocluso teardown"}}, see: "setup, uninstall"},
	{name: "uninstall", group: gAgents, short: "put your keys back, then disconnect ocluso", usage: []string{"uninstall [options]"}, human: true, also: "remove-ocluso delete-ocluso restore revert",
		long: "For life without ocluso. It lists what it would do and asks first. Then keys go back in plain text into the shell files, .env files, config files, MCP settings and logins they were taken out of; key files and SSH keys go back to their folders; what else ocluso added is taken away; and stored keys can be read without ocluso. Your shell and AI tools are disconnected last, once nothing needs ocluso. If a step fails it stops, everything goes on working, and the next run goes on from there. No stored key and no program is deleted; it ends with how to do that.",
		opts: []option{oDry, oYes, {"in-git", "", "", "also write keys into files that git has. Don't commit them", ""}, {"anyway", "", "", "go on although something listed will stop working", ""}},
		ex:   [][2]string{{"See it first", "ocluso uninstall --dry-run"}, {"Do it", "ocluso uninstall"}}, see: "teardown, migrate, keep, logins"},
	{name: "integrations", group: gAgents, short: "which tools and MCP servers are connected, and what is missing", usage: []string{"integrations [--json]"}, opts: []option{oJSON}, also: "tools apps plugins connections",
		ex: [][2]string{{"Show all", "ocluso integrations"}, {"For a script", "ocluso integrations --json"}}, see: "setup, mcp-keys"},
	{name: "mcp-keys", group: gAgents, short: "keys written in MCP server settings: find them, move them", usage: []string{"mcp-keys [--file FILE]", "mcp-keys move [SERVER...] [options]", "mcp-keys pin SERVER [options]", "mcp-keys approve"}, takes: "move|pin|approve", also: "mcpkeys version",
		long: "pin writes the exact version npx has now into a server's settings, so that each start runs the same code. It never asks the network; if no version is known here, write one by hand. A server that gets keys from ocluso then needs your approval again.",
		opts: []option{{"file", "", "FILE,...", "another settings file", "files"}, oDry, oYes, oJSON},
		ex:   [][2]string{{"Find them", "ocluso mcp-keys"}, {"Move one server's keys", "ocluso mcp-keys move github"}, {"Fix the version one server starts", "ocluso mcp-keys pin github"}}, see: "integrations"},
	{name: "mcp", group: gAgents, short: "connect another AI app to ocluso", usage: []string{"mcp add [TOOL] [options]", "mcp add --file SETTINGS.json", "mcp"}, takes: "any",
		long: "setup already connects the tools it knows. mcp alone is the server those tools start.",
		opts: []option{{"file", "", "FILE", "with add: the app's MCP settings", "files"}, oDry, {"diff", "d", "", "show every changed line", ""}, oYes},
		ex:   [][2]string{{"Windsurf", "ocluso mcp add windsurf"}, {"Any other app", "ocluso mcp add --file ~/.someapp/mcp.json"}}, see: "setup, integrations"},
	{name: "completion", group: gAgents, short: "complete with the Tab key (setup does this for you)", usage: []string{"completion zsh|bash|fish"}, takes: "zsh|bash|fish", also: "completions autocomplete tab",
		opts: []option{{"functions", "", "", "without the part that switches it on", ""}},
		ex:   [][2]string{{"zsh, in ~/.zshrc after compinit", `eval "$(ocluso completion zsh)"`}, {"bash, in ~/.bashrc", `eval "$(ocluso completion bash)"`}}},

	{name: "backend", aliases: []string{"store"}, group: gStore, short: "where new keys are kept: keychain, 1Password, another manager", usage: []string{"backend", "backend set keychain|1password [--vault NAME]", "backend set PLACE"}, takes: "set|keychain|1password", also: "storage keychain",
		long: "PLACE is where a team keeps keys in Vault, AWS, Google Cloud, Azure, Doppler or Infisical, written like a reference without the key's name; `ocluso sources` shows one for each. " +
			"New keys are then written there once, under their name, and read there each time a command needs them: keys you add, and keys ocluso takes out of your files (start, convert, mcp-keys). Nothing that is there already is overwritten. " +
			"Program logins, key files, keys behind Touch ID and keys an AI agent adds stay on this computer.",
		opts: []option{{"vault", "", "NAME", "which 1Password vault", ""}, oJSON},
		ex:   [][2]string{{"Where is each key?", "ocluso backend"}, {"New keys go to 1Password", "ocluso backend set 1password"}, {"New keys go to Vault", "ocluso backend set 'vault://secret/team'"}}, see: "migrate, sources"},
	{name: "move", group: gStore, short: "set up your keys on a new computer",
		usage: []string{"move --save [FILE]", "move FILE [--dry-run]"}, human: true, takes: "files", also: "new-laptop new-mac backup restore switch",
		long: "On the old computer, --save writes the names and settings of your keys to a file (ocluso-keys.json). No key is in it. On the new one, `ocluso move FILE` shows what it would do and asks first. " +
			"Keys kept in 1Password or another secret manager work again by themselves. For the others, ocluso asks you to paste a new key. Run it again to continue where you stopped.",
		opts: []option{{"save", "", "", "write the list", ""}, oDry}, ex: [][2]string{{"On the old computer", "ocluso move --save"}, {"On the new one", "ocluso move ocluso-keys.json"}}, see: "migrate, setup"},
	{name: "migrate", group: gStore, short: "move keys between keychain, 1Password and other managers", usage: []string{"migrate --to keychain|1password [NAME...] [--keep-old]", "migrate --to PLACE NAME... [--keep-old]", "migrate --to keychain --plain|--encrypted [NAME...]", "migrate --from-tokenward [--remove-old]"}, human: true, takes: "names", also: "move-keys transfer unseal decrypt encrypt",
		opts: []option{{"to", "", "PLACE", "where to: keychain, 1password, or a place in another secret manager such as vault://secret/team", ""}, {"keep-old", "", "", "leave a copy in the old place", ""}, {"plain", "", "", "keys in the keychain decrypted, and none encrypted from now on (before an uninstall or a downgrade)", ""}, {"encrypted", "", "", "encrypt them again", ""}, {"from-tokenward", "", "", "copy everything from tokenward, ocluso's old name", ""}, {"remove-old", "", "", "then delete the old values", ""}},
		ex:   [][2]string{{"One key", "ocluso migrate --to 1password GITHUB_TOKEN"}, {"All of them, back", "ocluso migrate --to keychain"}, {"Before an uninstall", "ocluso migrate --to keychain --plain"}}, see: "backend"},
	{name: "sources", group: gStore, short: "other secret managers ocluso can read from and write to", usage: []string{"sources [--json]"}, opts: []option{oJSON}, also: "managers vaults vault",
		ex: [][2]string{{"List them", "ocluso sources"}, {"Use a key from one", "ocluso add STRIPE_KEY --from 'op://Work/Stripe/key'"}}, see: "add --from"},

	{name: "help", aliases: []string{"-h", "--help"}, group: gStart, short: "help for a command", usage: []string{"help [COMMAND]", "help all"}, takes: "help", also: "commands manual man",
		opts: []option{{"man", "", "", "print the manual page", ""}}, ex: [][2]string{{"One command", "ocluso help add"}, {"Everything", "ocluso help all"}}},
	{name: "version", aliases: []string{"--version", "-V"}, group: gStart, short: "which ocluso this is", usage: []string{"version"},
		ex: [][2]string{{"Show it", "ocluso version"}, {"All copies on your PATH", "which -a ocluso"}}},
	// Started by other programs; their arguments are never looked at.
	{name: "shim-exec", takes: "raw"}, {name: "mcp-run", takes: "raw"}, {name: "hook", takes: "raw"}, {name: "kube-login", takes: "raw"}, {name: "git-login", takes: "raw"}, {name: "aws-login", takes: "raw"}, {name: "docker-login", takes: "raw"}, {name: "terraform-login", takes: "raw"}, {name: "broker", takes: "raw"},
}

var exitCodes = `0   fine
1   it failed, or the answer is no
2   list, check, doctor: a problem. commit-check: could not check. project check: something is missing
3   list, check: unknown, because a provider could not be reached
64  wrong usage: nothing was done
run passes on the exit code of the command it ran (127: command not found).`

func findCommand(name string) *command {
	for _, c := range commands {
		if c.name == name || contains(c.aliases, name) {
			return c
		}
	}
	return nil
}

func (c *command) option(name string) *option {
	for i, o := range c.opts {
		if o.long == name || o.short != "" && o.short == name {
			return &c.opts[i]
		}
	}
	return nil
}
