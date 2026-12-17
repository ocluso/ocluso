package rules

import (
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, src string) *Set {
	t.Helper()
	s, err := Parse(src, "rules.toml", "/Users/me")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestExampleParses(t *testing.T) {
	s := mustParse(t, Example)
	if !s.Watch || len(s.Keys) != 1 {
		t.Fatalf("watch=%v keys=%d", s.Watch, len(s.Keys))
	}
	k := s.Keys[0]
	if k.Class[Admin].Kind != TouchIDEach || k.Class[Write].Window != 15*time.Minute || k.Agents[Write].Kind != Deny || k.Remote[Read].Kind != TouchIDEach {
		t.Fatalf("got %+v", k)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, src := range []string{
		"color = \"red\"\n",                                    // unknown top-level setting
		"[key.A]\nread = \"maybe\"\n",                          // unknown decision
		"[key.A]\nreed = \"allow\"\n",                          // misspelt class
		"[key.A]\nread = allow\n",                              // no quotes
		"[key.A]\nread = \"allow\"\nread = \"deny\"\n",         // twice
		"[key.A]\n[key.A]\n",                                   // table twice
		"[keys.A]\n",                                           // unknown table
		"[key.A.robots]\n",                                     // unknown part
		"[key.A.rule]\ncommand = \"gh\"\ndo = \"deny\"\n",      // single brackets
		"[[key.A.rule]]\ncommand = \"gh\"\n",                   // no do
		"[[key.A.rule]]\ndo = \"deny\"\n",                      // no command
		"[[key.A.rule]]\ncommand = \"gh\"\ndo = \"deny\"\nrequest = \"PUT x\"\n", // gateway not built
		"[[key.A.rule]]\ncommand = \"gh\"\ndo = \"deny\"\nwho = \"robots\"\n",
		"[[key.A.rule]]\ncommand = \"gh\"\ndo = \"deny\"\nfolder = \"relative/dir\"\n",
		"[key.A]\nwrite = \"touch-id 30s\"\n", // below the minimum
		"[key.A]\nwrite = \"touch-id 24h\"\n", // above the maximum
		"version = 2\n",
		"watch = \"yes\"\n",
		"[key.A\n",
	} {
		if _, err := Parse(src, "rules.toml", "/Users/me"); err == nil {
			t.Errorf("accepted:\n%s", src)
		} else if !strings.Contains(err.Error(), "rules.toml") {
			t.Errorf("error doesn't say where: %v", err)
		}
	}
}

func TestParseRule(t *testing.T) {
	s := mustParse(t, `
watch = false  # enforce
[key."PROD_*"]
admin = 'deny'
[[key."PROD_*".rule]]
command = "gh release *"   # a comment with "quotes"
do = "touch-id each"
who = "people"
folder = "~/work"
[[key."PROD_*".rule]]
command = "git push *"
do = "deny"
[provider.github]
read = "notify"
`)
	if s.Watch {
		t.Fatal("watch = false not read")
	}
	k := s.Keys[0]
	if k.Pattern != "PROD_*" || len(k.Rules) != 2 || k.Rules[0].Folder != "/Users/me/work" || k.Rules[0].Who != "people" {
		t.Fatalf("got %+v", k)
	}
	if !s.Keys[1].IsProvider || !s.Keys[1].Covers("ANY", "github") || s.Keys[1].Covers("ANY", "gitlab") {
		t.Fatalf("provider table: %+v", s.Keys[1])
	}
}

func use(key, program string, args ...string) Use {
	return Use{Key: key, Provider: "github", Action: Classify(program, args), Folder: "/Users/me/src"}
}

func TestDecide(t *testing.T) {
	user := mustParse(t, Example)
	company := mustParse(t, "[provider.github]\nadmin = \"approve\"\nread = \"allow\"\n")
	company.Source = "company"
	sets := []*Set{company, user}

	cases := []struct {
		u    Use
		want string
	}{
		{use("GITHUB_TOKEN", "gh", "pr", "list"), "allow"},
		{use("GITHUB_TOKEN", "gh", "pr", "create", "--title", "x"), "touch-id 15m"},
		{use("GITHUB_TOKEN", "gh", "secret", "set", "X"), "approve"}, // the company's is stricter
		{use("GITHUB_TOKEN", "gh", "frobnicate"), "touch-id each"},   // unknown
		{use("OTHER", "gh", "secret", "set", "X"), "approve"},        // only the company covers it
		{use("GITHUB_TOKEN", "gh", "version"), "allow"},              // no key needed
	}
	for _, c := range cases {
		r := Decide(sets, c.u)
		if got := r.Decision.String(); got != c.want {
			t.Errorf("%s %v: %s, want %s (because %v)", c.u.Action.Program, c.u.Action.Args, got, c.want, r.Because)
		}
	}

	agent := use("GITHUB_TOKEN", "gh", "pr", "create")
	agent.Who.Agent = "claude-code"
	if r := Decide(sets, agent); r.Decision.Kind != Deny {
		t.Errorf("agent write: %v", r.Decision)
	}
	remote := use("GITHUB_TOKEN", "gh", "pr", "list")
	remote.Who.Remote = true
	if r := Decide(sets, remote); r.Decision.Kind != TouchIDEach || !r.RemoteRefused {
		t.Errorf("remote read: %+v", r)
	}
	// No rules for a key: nothing changes.
	if r := Decide([]*Set{user}, use("OTHER", "gh", "secret", "set")); r.Ruled || r.Decision.Kind != Allow {
		t.Errorf("unruled key: %+v", r)
	}
	// A user's allow can't loosen the company's approve.
	loose := mustParse(t, "[key.GITHUB_TOKEN]\nadmin = \"allow\"\n[[key.GITHUB_TOKEN.rule]]\ncommand = \"gh secret *\"\ndo = \"allow\"\n")
	if r := Decide([]*Set{company, loose}, use("GITHUB_TOKEN", "gh", "secret", "set", "X")); r.Decision.Kind != Approve {
		t.Errorf("loosened: %v", r.Decision)
	}
	// watch = false anywhere enforces.
	if !Decide(sets, use("GITHUB_TOKEN", "gh", "pr", "list")).Watch {
		t.Error("expected watch")
	}
}

func TestStricter(t *testing.T) {
	a, _ := ParseDecision("touch-id 15m")
	b, _ := ParseDecision("touch-id 1h")
	if !a.Stricter(b) || b.Stricter(a) {
		t.Error("shorter window should be stricter")
	}
	for i := Allow; i < Deny; i++ {
		if !(Decision{Kind: i + 1}).Stricter(Decision{Kind: i}) {
			t.Errorf("%v not stricter than %v", i+1, i)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	s := mustParse(t, `
[key.GITHUB_TOKEN]
[[key.GITHUB_TOKEN.rule]]
command = "gh release *"
do = "deny"
[[key.GITHUB_TOKEN.rule]]
command = "gh pr merge"
do = "touch-id each"
who = "agents"
[[key.GITHUB_TOKEN.rule]]
command = "git push *"
do = "notify"
folder = "/Users/me/src"
`)
	if r := Decide([]*Set{s}, use("GITHUB_TOKEN", "gh", "-R", "o/r", "release", "create", "v1")); r.Decision.Kind != Deny {
		t.Errorf("release with -R before it: %v", r.Decision)
	}
	if r := Decide([]*Set{s}, use("GITHUB_TOKEN", "gh", "pr", "merge", "12")); r.Decision.Kind == TouchIDEach {
		t.Error("rule for agents applied to a person; also: 'gh pr merge' shouldn't match 'gh pr merge 12'")
	}
	u := use("GITHUB_TOKEN", "gh", "pr", "merge")
	u.Who.Agent = "codex"
	if r := Decide([]*Set{s}, u); r.Decision.Kind != TouchIDEach {
		t.Errorf("agent merge: %v", r.Decision)
	}
	in := use("GITHUB_TOKEN", "git", "push", "origin", "main")
	if r := Decide([]*Set{s}, in); r.Decision.Kind != Notify {
		t.Errorf("push in folder: %v", r.Decision)
	}
	in.Folder = "/Users/me/srcother"
	if r := Decide([]*Set{s}, in); r.Decision.Kind == Notify {
		t.Error("folder matched a sibling with the same prefix")
	}
}

func TestClassifyGH(t *testing.T) {
	cases := []struct {
		args string
		want Class
	}{
		{"pr list", Read},
		{"pr list -R cli/cli --state open", Read},
		{"-R o/r pr view 3", Read},
		{"pr create --title x --body y", Write},
		{"pr merge 3 --squash", Write},
		{"pr merge 3 --admin", Admin},
		{"secret set DEPLOY_KEY", Admin},
		{"secret list", Read},
		{"-R o/r secret set X --body v", Admin},
		{"release create v1.0", Admin},
		{"workflow run deploy.yml", Admin},
		{"repo delete o/r --yes", Admin},
		{"repo sync --force", Admin},
		{"repo sync", Write},
		{"issue delete 4", Admin},
		{"codespace ssh", Write},
		{"codespace ports", Write},
		{"codespace ports forward 80:80", Write},
		{"codespace ports visibility 80:public", Admin},
		{"repo deploy-key add key.pub", Admin},
		{"repo deploy-key list", Read},
		{"auth login", Admin},
		{"auth status", Read},
		{"version", None},
		{"", None},
		{"secret set X --help", None},
		{"my-alias", Unknown},
		{"copilot", Unknown},
		{"newgroup newcmd", Unknown},
		{"pr frobnicate", Unknown},
		// gh api: method from -X, or POST when fields are given
		{"api repos/o/r", Read},
		{"api repos/o/r/issues -f title=x", Write},
		{"api -X PUT repos/o/r/actions/secrets/X -f encrypted_value=e", Admin},
		{"api --method=DELETE repos/o/r/issues/comments/1", Admin},
		{"api -XPATCH repos/o/r", Admin},
		{"api repos/o/r/hooks -F url=https://x", Admin},
		{"api -X PUT repos/o/r/collaborators/bob", Admin},
		{"api user/keys --input key.json", Admin},
		{"api -X POST repos/o/r/releases/generate-notes", Admin}, // strict: changes nothing, but releases
		{"api https://evil.example/x", Unknown},
		{"api", Unknown},
		{"api -X GET search/issues -f q=bug", Read},
	}
	for _, c := range cases {
		a := Classify("gh", strings.Fields(c.args))
		if a.Class != c.want {
			t.Errorf("gh %s: %v (%s; %s), want %v", c.args, a.Class, a.Label, a.Why, c.want)
		}
	}
}

func TestClassifyGraphQL(t *testing.T) {
	cases := []struct {
		q    string
		want Class
	}{
		{`query { viewer { login } }`, Read},
		{`{ viewer { login } }`, Read},
		{`query PullRequestList($owner: String!, $repo: String!) { repository(owner: $owner, name: $repo) { pullRequests(first: 10) { nodes { number } } } }`, Read},
		{`fragment pr on PullRequest { number } query Q { repository(owner:"o", name:"r") { pullRequest(number: 1) { ...pr } } }`, Read},
		{`mutation { addComment(input: {subjectId: "x", body: "hi"}) { clientMutationId } }`, Write},
		{`mutation M($input: MergePullRequestInput!) { mergePullRequest(input: $input) { clientMutationId } }`, Write},
		{`mutation { archiveRepository(input: {repositoryId: "x"}) { clientMutationId } }`, Admin},
		// aliases: every top-level field counts
		{`mutation { add_000: addProjectV2ItemById(input: {}) { item { id } } delete_001: deleteProjectV2(input: {}) { projectV2 { id } } }`, Admin},
		// a mutation gh never sends
		{`mutation { createDeployKey(input: {}) { id } }`, Admin},
		{`mutation { updateBranchProtectionRule(input: {}) { clientMutationId } }`, Admin},
		// a string that looks like a mutation is still a query
		{`query { search(query: "mutation { deleteRepository }", type: ISSUE, first: 1) { issueCount } }`, Read},
		{`# mutation in a comment
query { viewer { login } }`, Read},
		// several operations in one document: the strictest counts
		{`query A { viewer { login } } mutation B { closeIssue(input: {}) { clientMutationId } }`, Write},
		// a fragment spread at the top of a mutation can't be checked
		{`mutation { ...F } fragment F on Mutation { deleteIssue(input: {}) { clientMutationId } }`, Unknown},
		{`subscription { x }`, Unknown},
		{`mutation { }`, Unknown},
		{`mutation { "unterminated }`, Unknown},
		{``, Unknown},
	}
	for _, c := range cases {
		got, why := classifyGraphQL(c.q)
		if got != c.want {
			t.Errorf("%s: %v (%s), want %v", c.q, got, why, c.want)
		}
	}
	// Through the command line, including a query read from a file.
	if a := Classify("gh", []string{"api", "graphql", "-f", "query=mutation { closeIssue(input: {}) { clientMutationId } }"}); a.Class != Write {
		t.Errorf("gh api graphql -f query=mutation: %v", a.Class)
	}
	if a := Classify("gh", []string{"api", "graphql", "-F", "query=@q.graphql"}); a.Class != Unknown {
		t.Errorf("query from a file: %v", a.Class)
	}
}

func TestClassifyGit(t *testing.T) {
	cases := []struct {
		args string
		want Class
	}{
		{"fetch origin", Read},
		{"-C /x pull --ff-only", Read},
		{"clone https://github.com/o/r", Read},
		{"push origin main", Write},
		{"push -u origin feature", Write},
		{"push --force origin main", Admin},
		{"push -uf origin main", Admin},
		{"push --force-with-lease", Admin},
		{"push origin +main", Admin},
		{"push origin :old-branch", Admin},
		{"push --delete origin old", Admin},
		{"push -d origin old", Admin},
		{"push --tags", Admin},
		{"push origin v1.0:refs/tags/v1.0", Admin},
		{"push --mirror", Admin},
		{"-c http.extraheader=x push origin main", Write},
		{"status", None},
		{"commit -m msg", None},
		{"credential fill", Unknown},
	}
	for _, c := range cases {
		a := Classify("/usr/bin/git", strings.Fields(c.args))
		if a.Class != c.want {
			t.Errorf("git %s: %v (%s), want %v", c.args, a.Class, a.Why, c.want)
		}
	}
	if a := Classify("tofu", []string{"apply"}); a.Class != Unknown {
		t.Errorf("a program without a pack: %v", a.Class)
	}
}

func TestMatchCommand(t *testing.T) {
	cases := []struct {
		p, cmd string
		want   bool
	}{
		{"gh release *", "gh release create v1", true},
		{"gh release *", "gh release", true},
		{"gh release", "gh release create", false},
		{"gh secret set", "gh -R o/r secret set", true}, // -R's value is skipped
		{"gh secret set", "gh -R o/r secret set X", false}, // "X" is one word more
		{"gh secret set *", "gh -R o/r secret set X", true},
		{"git push *", "git -C /x push origin main", true},
		{"g? push *", "gh push", true},
		{"g? push *", "git status", false},
		{"g? *", "gh pr list", true},
	}
	for _, c := range cases {
		f := strings.Fields(c.cmd)
		if got := MatchCommand(c.p, f[0], f[1:]); got != c.want {
			t.Errorf("%q vs %q: %v", c.p, c.cmd, got)
		}
	}
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"api graphql -f query=mutation{a}", "pr list", "push -f", "api -X", "-R"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		args := strings.Fields(s)
		Classify("gh", args)
		Classify("git", args)
		classifyGraphQL(s)
	})
}

func FuzzParse(f *testing.F) {
	f.Add(Example)
	f.Fuzz(func(t *testing.T, s string) {
		set, err := Parse(s, "rules.toml", "/h")
		if err == nil && set == nil {
			t.Fatal("nil set without an error")
		}
	})
}
