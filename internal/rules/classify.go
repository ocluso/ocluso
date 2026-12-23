package rules

import (
	"path/filepath"
	"strings"
)

// Action is what a command is about to do with a key.
type Action struct {
	Program string   // the program's name, as in gh
	Args    []string // its arguments
	Class   Class
	// Label says it in words for a prompt or the log: "gh secret set".
	Label string
	// Why says how the class was worked out, when it isn't the command alone:
	// "--admin skips branch protection".
	Why string
}

// Classify sorts a command into a class. Programs without a pack, and
// commands a pack doesn't know, are Unknown.
func Classify(program string, args []string) Action {
	program = filepath.Base(program)
	a := Action{Program: program, Args: args, Class: Unknown, Label: program}
	switch program {
	case "gh":
		classifyGH(&a)
	case "git":
		classifyGit(&a)
	case "aws":
		classifyAWS(&a)
	case "kubectl":
		classifyKubectl(&a)
	}
	return a
}

// Packs are the programs ocluso can classify.
func Packs() []string { return []string{"gh", "git", "aws", "kubectl"} }

// --- gh ----------------------------------------------------------------------
//
// From gh 2.92.0's source: every subcommand and the API calls it makes (the
// plan's rules/gh-api-map.md). Admin, beyond secrets and releases: what can't
// be undone (deletes), what changes who may do what, and what runs code.

var ghCommands = map[string]Class{
	// read
	"agent-task list": Read, "agent-task view": Read, "attestation download": Read, "attestation inspect": Read,
	"attestation trusted-root": Read, "attestation verify": Read, "auth status": Read, "browse": Read,
	"cache list": Read, "codespace code": Read, "codespace list": Read, "codespace select": Read, "codespace view": Read,
	"extension browse": Read, "extension list": Read, "extension search": Read,
	"gist clone": Read, "gist list": Read, "gist view": Read, "gpg-key list": Read,
	"issue list": Read, "issue status": Read, "issue view": Read, "label list": Read, "org list": Read,
	"pr checkout": Read, "pr checks": Read, "pr diff": Read, "pr list": Read, "pr status": Read, "pr view": Read,
	"project field-list": Read, "project item-list": Read, "project list": Read, "project view": Read,
	"release download": Read, "release list": Read, "release verify": Read, "release verify-asset": Read, "release view": Read,
	"repo autolink list": Read, "repo autolink view": Read, "repo clone": Read, "repo credits": Read,
	"repo deploy-key list": Read, "repo garden": Read, "repo gitignore list": Read, "repo gitignore view": Read,
	"repo license list": Read, "repo license view": Read, "repo list": Read, "repo set-default": Read, "repo view": Read,
	"ruleset check": Read, "ruleset list": Read, "ruleset view": Read,
	"run download": Read, "run list": Read, "run view": Read, "run watch": Read,
	"search code": Read, "search commits": Read, "search issues": Read, "search prs": Read, "search repos": Read,
	"secret list": Read, "skill preview": Read, "skill search": Read, "ssh-key list": Read, "status": Read,
	"variable get": Read, "variable list": Read, "workflow list": Read, "workflow view": Read,

	// write
	"agent-task create": Write,
	// These start a stopped codespace, which costs money.
	"codespace cp": Write, "codespace edit": Write, "codespace jupyter": Write, "codespace logs": Write,
	"codespace ports": Write, "codespace rebuild": Write, "codespace ssh": Write, "codespace stop": Write,
	"gist create": Write, "gist edit": Write, "gist rename": Write,
	"issue close": Write, "issue comment": Write, "issue create": Write, "issue develop": Write, "issue edit": Write,
	"issue lock": Write, "issue pin": Write, "issue reopen": Write, "issue transfer": Write, "issue unlock": Write, "issue unpin": Write,
	"label clone": Write, "label create": Write, "label edit": Write,
	"pr close": Write, "pr comment": Write, "pr create": Write, "pr edit": Write, "pr merge": Write, "pr ready": Write,
	"pr reopen": Write, "pr revert": Write, "pr review": Write, "pr update-branch": Write,
	"project close": Write, "project copy": Write, "project create": Write, "project edit": Write, "project field-create": Write,
	"project item-add": Write, "project item-archive": Write, "project item-create": Write, "project item-edit": Write,
	"project link": Write, "project mark-template": Write, "project unlink": Write,
	"repo create": Write, "repo fork": Write, "repo sync": Write,

	// admin
	"auth login": Admin, "auth logout": Admin, "auth refresh": Admin, "auth setup-git": Admin, "auth switch": Admin,
	"cache delete": Admin, "codespace create": Admin, "codespace delete": Admin, "codespace ports visibility": Admin,
	"gist delete": Admin, "gpg-key add": Admin, "gpg-key delete": Admin,
	"issue delete": Admin, "label delete": Admin,
	"project delete": Admin, "project field-delete": Admin, "project item-delete": Admin,
	"release create": Admin, "release delete": Admin, "release delete-asset": Admin, "release edit": Admin, "release upload": Admin,
	"repo archive": Admin, "repo autolink create": Admin, "repo autolink delete": Admin, "repo delete": Admin,
	"repo deploy-key add": Admin, "repo deploy-key delete": Admin, "repo edit": Admin, "repo rename": Admin, "repo unarchive": Admin,
	"run cancel": Admin, "run delete": Admin, "run rerun": Admin,
	"secret delete": Admin, "secret set": Admin, "skill publish": Admin,
	"ssh-key add": Admin, "ssh-key delete": Admin, "variable delete": Admin, "variable set": Admin,
	"workflow disable": Admin, "workflow enable": Admin, "workflow run": Admin,

	// no key needed
	"accessibility": None, "actions": None, "alias delete": None, "alias import": None, "alias list": None, "alias set": None,
	"completion": None, "config clear-cache": None, "config get": None, "config list": None, "config set": None,
	"extension create": None, "extension remove": None, "licenses": None, "version": None, "help": None,
	// gh prints its own login here. ocluso hides it; still, nothing else needs it.
	"auth token": Admin,
}

// ghGroups are gh's commands that take a subcommand.
var ghGroups = map[string]bool{}

func init() {
	for c := range ghCommands {
		if g, _, ok := strings.Cut(c, " "); ok {
			ghGroups[g] = true
		}
	}
	// repo autolink/deploy-key/gitignore/license and codespace ports take a third word.
	for _, g := range []string{"repo autolink", "repo deploy-key", "repo gitignore", "repo license", "codespace ports"} {
		ghGroups[g] = true
	}
}

func classifyGH(a *Action) {
	words := positional("gh", a.Args)
	if len(words) == 0 {
		a.Class, a.Label = None, "gh"
		return
	}
	if exact(a.Args, "--help", "-h") {
		a.Class, a.Label = None, "gh help"
		return
	}
	if words[0] == "api" {
		a.Label = "gh api"
		classifyGHAPI(a, words[1:])
		return
	}
	// The longest known command among the first three words.
	name := ""
	for n := 1; n <= 3 && n <= len(words); n++ {
		w := strings.Join(words[:n], " ")
		if _, ok := ghCommands[w]; ok {
			name = w
		}
		if !ghGroups[w] {
			break
		}
	}
	if name == "" {
		// An alias, an extension, or a command newer than this table.
		a.Label = "gh " + strings.Join(words[:min(2, len(words))], " ")
		a.Why = "not a gh command ocluso knows (an alias, an extension, or a newer gh)"
		return
	}
	// "codespace ports" lists and forwards; "codespace ports visibility" is the admin one.
	a.Class, a.Label = ghCommands[name], "gh "+name
	switch {
	case name == "pr merge" && hasFlag(a.Args, "--admin"):
		a.Class, a.Why = Admin, "--admin merges past branch protection"
	case name == "repo sync" && hasFlag(a.Args, "--force"):
		a.Class, a.Why = Admin, "--force can drop commits on GitHub"
	case name == "repo create" && hasFlag(a.Args, "--push") && hasFlag(a.Args, "--source", "-s"):
		a.Why = "pushes an existing repository"
	}
}

// classifyGHAPI sorts `gh api` by its method and path, as gh works them out:
// GET unless fields or --input are given, then POST.
func classifyGHAPI(a *Action, words []string) {
	method := strings.ToUpper(flagValue(a.Args, "-X", "--method"))
	fields := hasFlag(a.Args, "-f", "-F", "--field", "--raw-field", "--input")
	if method == "" {
		method = "GET"
		if fields {
			method = "POST"
		}
	}
	if len(words) == 0 {
		a.Why = "no path"
		return
	}
	p := words[0]
	a.Label = "gh api " + method + " " + p
	if strings.Contains(p, "://") {
		a.Why = "a full address can reach any host"
		return
	}
	if strings.TrimPrefix(p, "/") == "graphql" {
		doc, ok := graphqlQuery(a.Args)
		if !ok {
			a.Why = "the GraphQL query isn't on the command line"
			return
		}
		a.Class, a.Why = classifyGraphQL(doc)
		return
	}
	a.Class, a.Why = classifyREST(method, p)
}

// graphqlQuery finds -f query=… or -F query=… on the command line.
func graphqlQuery(args []string) (string, bool) {
	for i, x := range args {
		v := ""
		switch {
		case (x == "-f" || x == "-F" || x == "--field" || x == "--raw-field") && i+1 < len(args):
			v = args[i+1]
		case strings.HasPrefix(x, "-f") && len(x) > 2, strings.HasPrefix(x, "-F") && len(x) > 2:
			v = x[2:]
		case strings.HasPrefix(x, "--field="), strings.HasPrefix(x, "--raw-field="):
			_, v, _ = strings.Cut(x, "=")
		}
		if k, q, ok := strings.Cut(v, "="); ok && k == "query" {
			if strings.HasPrefix(q, "@") && (x == "-F" || strings.HasPrefix(x, "-F") || x == "--field") {
				return "", false // read from a file or stdin
			}
			return q, true
		}
	}
	return "", false
}

// classifyREST sorts a REST call. Reading never changes anything; among the
// rest, what touches secrets, keys, permissions, releases, workflows or deletes
// is admin. The gateway (a later layer) uses GitHub's own description of
// every endpoint instead of this list.
func classifyREST(method, p string) (Class, string) {
	p = "/" + strings.Trim(strings.SplitN(p, "?", 2)[0], "/")
	if method == "GET" || method == "HEAD" {
		return Read, ""
	}
	seg := strings.Split(strings.Trim(p, "/"), "/")
	has := func(s ...string) bool {
		for _, x := range seg {
			for _, y := range s {
				if x == y {
					return true
				}
			}
		}
		return false
	}
	switch {
	case method == "DELETE":
		return Admin, "deletes"
	case has("secrets", "variables", "keys", "gpg_keys", "ssh_signing_keys", "hooks", "collaborators", "invitations",
		"protection", "rulesets", "releases", "environments", "permissions", "teams", "members", "memberships",
		"dispatches", "rerun", "rerun-failed-jobs", "cancel", "force-cancel", "pages", "transfer", "deployments",
		"immutable-releases", "vulnerability-alerts", "automated-security-fixes", "actions"):
		return Admin, "changes " + p
	case len(seg) == 3 && seg[0] == "repos" && method == "PATCH":
		return Admin, "changes the repository's settings"
	case seg[0] == "orgs" && len(seg) == 2, seg[0] == "user" && len(seg) == 1:
		return Admin, "changes an account's settings"
	case has("refs") && method == "PATCH":
		return Admin, "moves a branch or tag on GitHub"
	}
	return Write, ""
}

// --- GraphQL ------------------------------------------------------------------

// ghMutations are the mutations gh itself sends. All are write, except the
// three admin ones. A mutation gh never sends is admin: it came through
// `gh api graphql`, and ocluso can't vouch for it.
var ghMutations = map[string]Class{
	"addComment": Write, "addLabelsToLabelable": Write, "addProjectV2DraftIssue": Write, "addProjectV2ItemById": Write,
	"addPullRequestReview": Write, "addReaction": Write, "addStar": Write, "archiveProjectV2Item": Write,
	"clearProjectV2ItemFieldValue": Write, "closeIssue": Write, "closePullRequest": Write, "convertPullRequestToDraft": Write,
	"copyProjectV2": Write, "createIssue": Write, "createLinkedBranch": Write, "createProjectV2": Write,
	"createProjectV2Field": Write, "createPullRequest": Write, "deleteIssue": Admin, "deleteIssueComment": Write,
	"deleteProjectV2": Admin, "deleteProjectV2Field": Admin, "deleteProjectV2Item": Write, "dequeuePullRequest": Write,
	"disablePullRequestAutoMerge": Write, "enablePullRequestAutoMerge": Write, "enqueuePullRequest": Write,
	"linkProjectV2ToRepository": Write, "linkProjectV2ToTeam": Write, "lockLockable": Write, "markProjectV2AsTemplate": Write,
	"markPullRequestReadyForReview": Write, "mergePullRequest": Write, "pinIssue": Write, "removeLabelsFromLabelable": Write,
	"removeReaction": Write, "removeStar": Write, "reopenIssue": Write, "reopenPullRequest": Write,
	"requestReviews": Write, "requestReviewsByLogin": Write, "revertPullRequest": Write, "transferIssue": Write,
	"unarchiveProjectV2Item": Write, "unlinkProjectV2FromRepository": Write, "unlinkProjectV2FromTeam": Write,
	"unlockLockable": Write, "unmarkProjectV2AsTemplate": Write, "unpinIssue": Write, "updateIssue": Write,
	"updateIssueComment": Write, "updateProjectV2": Write, "updateProjectV2ItemFieldValue": Write,
	"updatePullRequest": Write, "updatePullRequestBranch": Write, "updatePullRequestReview": Write,
	"addAssigneesToAssignable": Write, "removeAssigneesFromAssignable": Write, "replaceActorsForAssignable": Write,
	"archiveRepository": Admin, "unarchiveRepository": Admin, "updateRepository": Admin, "createRepository": Write,
	"cloneTemplateRepository": Write,
}

// classifyGraphQL reads a GraphQL document: queries only is read; a mutation
// is the strictest class among all its top-level fields, aliases included.
func classifyGraphQL(doc string) (Class, string) {
	ops, ok := graphqlOps(doc)
	if !ok {
		return Unknown, "the GraphQL document can't be read"
	}
	c, why := Read, "a GraphQL query"
	for _, op := range ops {
		switch op.kind {
		case "query":
		case "mutation":
			if len(op.fields) == 0 {
				return Unknown, "an empty GraphQL mutation"
			}
			for _, f := range op.fields {
				fc, known := ghMutations[f]
				if !known {
					fc = Admin
				}
				if fc > c {
					c, why = fc, "the GraphQL mutation "+f
					if !known {
						why += ", which gh itself never sends"
					}
				}
			}
		default: // subscription
			return Unknown, "a GraphQL " + op.kind
		}
	}
	return c, why
}

type gqlOp struct {
	kind   string
	fields []string // top-level field names, without aliases
}

// graphqlOps finds the operations of a document and the names of the fields
// at their top level. It reads enough GraphQL for that and no more:
// fragments and nested selections are skipped by counting braces.
func graphqlOps(doc string) ([]gqlOp, bool) {
	toks, ok := gqlTokens(doc)
	if !ok {
		return nil, false
	}
	var ops []gqlOp
	for i := 0; i < len(toks); {
		t := toks[i]
		switch {
		case t == "fragment":
			// fragment Name on Type { … }
			j := skipToBrace(toks, i)
			if j < 0 {
				return nil, false
			}
			i = skipBlock(toks, j)
		case t == "{" || t == "query" || t == "mutation" || t == "subscription":
			op := gqlOp{kind: "query"}
			if t != "{" {
				op.kind = t
			}
			j := i
			if t != "{" {
				j = skipToBrace(toks, i)
				if j < 0 {
					return nil, false
				}
			}
			fields, end, ok := topFields(toks, j)
			if !ok {
				return nil, false
			}
			op.fields = fields
			ops = append(ops, op)
			i = end
		default:
			return nil, false
		}
		if i < 0 {
			return nil, false
		}
	}
	return ops, len(ops) > 0
}

// skipToBrace returns the index of the next "{" at the top level (skipping
// variables in parentheses), or -1.
func skipToBrace(toks []string, i int) int {
	paren := 0
	for ; i < len(toks); i++ {
		switch toks[i] {
		case "(":
			paren++
		case ")":
			paren--
		case "{":
			if paren == 0 {
				return i
			}
		}
	}
	return -1
}

// skipBlock returns the index after the block that opens at toks[i] == "{".
func skipBlock(toks []string, i int) int {
	depth := 0
	for ; i < len(toks); i++ {
		switch toks[i] {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// topFields reads the selection set that opens at toks[i] == "{" and returns
// the names of its own fields (alias: name gives name).
func topFields(toks []string, i int) ([]string, int, bool) {
	var out []string
	depth, paren := 0, 0
	for ; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t == "(":
			paren++
		case t == ")":
			paren--
		case paren > 0:
		case t == "{":
			depth++
		case t == "}":
			depth--
			if depth == 0 {
				return out, i + 1, true
			}
		case depth == 1 && t == "...":
			// A fragment spread or inline fragment at the top: its fields count
			// too, and they can't be seen without resolving it.
			return nil, -1, false
		case depth == 1 && isName(t):
			if i+1 < len(toks) && toks[i+1] == ":" {
				if i+2 >= len(toks) || !isName(toks[i+2]) {
					return nil, -1, false
				}
				t = toks[i+2]
				i += 2
			}
			if i > 0 && toks[i-1] == "@" { // a directive, not a field
				continue
			}
			out = append(out, t)
		}
	}
	return nil, -1, false
}

func isName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// gqlTokens splits GraphQL into names, punctuation and (dropped) strings,
// numbers and comments.
func gqlTokens(s string) ([]string, bool) {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], `"""`):
			end := strings.Index(s[i+3:], `"""`)
			if end < 0 {
				return nil, false
			}
			out = append(out, `""`)
			i += end + 6
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' {
					j++
				}
				if j < len(s) && s[j] == '\n' {
					return nil, false
				}
			}
			if j >= len(s) {
				return nil, false
			}
			out = append(out, `""`)
			i = j + 1
		case strings.HasPrefix(s[i:], "..."):
			out = append(out, "...")
			i += 3
		case strings.ContainsRune("{}()[]:=@$!|&", rune(c)):
			out = append(out, string(c))
			i++
		case c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			j := i
			for j < len(s) && (s[j] == '_' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= '0' && s[j] <= '9') {
				j++
			}
			out = append(out, s[i:j])
			i = j
		case c == '-' || c >= '0' && c <= '9':
			j := i + 1
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.' || s[j] == 'e' || s[j] == 'E' || s[j] == '+' || s[j] == '-') {
				j++
			}
			out = append(out, "0")
			i = j
		default:
			return nil, false
		}
	}
	// A variable's name is $name: join them so that it isn't read as a field.
	var joined []string
	for i := 0; i < len(out); i++ {
		if out[i] == "$" && i+1 < len(out) {
			joined = append(joined, "$"+out[i+1])
			i++
			continue
		}
		joined = append(joined, out[i])
	}
	return joined, true
}

// --- git ----------------------------------------------------------------------

func classifyGit(a *Action) {
	words := positional("git", a.Args)
	if len(words) == 0 {
		a.Class, a.Label = None, "git"
		return
	}
	sub := words[0]
	a.Label = "git " + sub
	switch sub {
	case "fetch", "pull", "clone", "ls-remote", "remote":
		// "git remote update" fetches; "git remote add" uses no key, but asks nothing either.
		a.Class = Read
	case "submodule":
		a.Class = Read
	case "push":
		a.Class = Write
		switch {
		case hasFlag(a.Args, "--delete") || short(a.Args, 'd'):
			a.Class, a.Why = Admin, "deletes a branch or tag on the remote"
		case hasFlag(a.Args, "--mirror"):
			a.Class, a.Why = Admin, "--mirror can delete and overwrite everything on the remote"
		case hasFlag(a.Args, "--force", "--force-with-lease", "--force-if-includes") || short(a.Args, 'f'):
			a.Class, a.Why = Admin, "a force push can drop commits"
		case hasFlag(a.Args, "--tags", "--follow-tags"):
			a.Class, a.Why = Admin, "pushes tags, which can start a release"
		default:
			for _, r := range words[1:] {
				switch {
				case strings.HasPrefix(r, "+"):
					a.Class, a.Why = Admin, "a refspec with + is a force push"
				case strings.HasPrefix(r, ":"):
					a.Class, a.Why = Admin, "a refspec starting with : deletes"
				case strings.HasPrefix(r, "refs/tags/") || strings.Contains(r, ":refs/tags/"):
					a.Class, a.Why = Admin, "pushes a tag, which can start a release"
				}
			}
		}
	case "lfs":
		a.Class = Read
		if len(words) > 1 && words[1] == "push" {
			a.Class = Write
		}
	case "credential", "credential-osxkeychain", "credential-store", "credential-cache":
		a.Why = "a credential helper hands out the key itself"
	default:
		// commit, status, log…: nothing that reaches a server.
		a.Class = None
	}
}

// --- flags ----------------------------------------------------------------------

// hasFlag reports whether any of the flags is set, as -x, --long, --long=v or
// (for one-letter flags) -xv, before a "--".
func hasFlag(args []string, flags ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, f := range flags {
			if a == f || strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"=") || len(f) == 2 && f[0] == '-' && f[1] != '-' && strings.HasPrefix(a, f) && !strings.HasPrefix(a, "--") {
				return true
			}
		}
	}
	return false
}

// exact reports whether any of the flags is given exactly as written.
func exact(args []string, flags ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, f := range flags {
			if a == f {
				return true
			}
		}
	}
	return false
}

// short reports whether a one-letter flag is given, alone or in a group like
// -uf. Only for programs whose one-letter flags here take no value.
func short(args []string, letter byte) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for i := 1; i < len(a); i++ {
			c := a[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				break
			}
			if c == letter {
				return true
			}
		}
	}
	return false
}

// flagValue returns the value of the last of the flags given, or "".
func flagValue(args []string, flags ...string) string {
	v := ""
	for i, a := range args {
		if a == "--" {
			break
		}
		for _, f := range flags {
			switch {
			case a == f && i+1 < len(args):
				v = args[i+1]
			case strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"="):
				v = a[len(f)+1:]
			case len(f) == 2 && f[1] != '-' && strings.HasPrefix(a, f) && len(a) > 2 && !strings.HasPrefix(a, "--"):
				v = a[2:]
			}
		}
	}
	return v
}
