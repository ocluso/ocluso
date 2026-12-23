package cli

import (
	"encoding/json"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/DeeAjayi/ocluso/internal/checks"
	"github.com/DeeAjayi/ocluso/internal/setup"
	"github.com/DeeAjayi/ocluso/internal/sources"
	"github.com/DeeAjayi/ocluso/internal/store"
)

// startJSON is `start --dry-run --json`: what `start --yes` would do, for the
// app's first screen. Names only.
func startJSON(w io.Writer, f *store.File, ks []*startKey, changes []setup.Change, env *convertPlan, move []startMCP, left []string) error {
	type key struct {
		Name     string     `json:"name"`
		File     string     `json:"file"`
		Line     int        `json:"line"`
		Action   string     `json:"action"` // move | keep
		Commands []string   `json:"commands,omitempty"`
		Reason   string     `json:"reason,omitempty"` // why it stays
		Ask      bool       `json:"ask,omitempty"`    // it can move once the user says what uses it
		Plain    bool       `json:"plain,omitempty"`  // the file holds the key itself
		Seal     *startSeal `json:"seal,omitempty"`   // can it be Sealed from the start; only for keys that can move, on a Mac
		Danger   string     `json:"danger,omitempty"` // why it can do real damage ("called PROD", "a live Stripe key"); the app suggests a level from it
	}
	type mcp struct {
		Server string   `json:"server"`
		App    string   `json:"app"`
		File   string   `json:"file"`
		Keys   []string `json:"keys"`
	}
	type envFile struct {
		File string   `json:"file"`
		Vars []string `json:"vars"`
	}
	out := struct {
		Keys  []key     `json:"keys"`  // in shell files
		Tools []string  `json:"tools"` // shell, claude… that would be connected; empty if all are
		Files int       `json:"files"` // how many settings files that changes
		MCP   []mcp     `json:"mcp"`   // servers whose keys would move
		Env   []envFile `json:"env"`   // of the folder it runs in
		Left  []string  `json:"left"`  // what else was found and stays as it is, and why
		Guess []string  `json:"guess"` // installed programs that often use a key
	}{Guess: append([]string{}, startGuesses()...), Keys: []key{}, Tools: []string{}, Files: len(changes), MCP: []mcp{}, Env: []envFile{}, Left: append([]string{}, left...)}
	seals := startSeals(f, ks, env, move)
	for _, k := range ks {
		v := key{Name: k.Name, File: k.File, Line: k.Line, Action: "move", Commands: k.commands, Reason: k.skip, Ask: k.skip == unlinked, Plain: k.Kind == "literal", Seal: seals[k]}
		if v.Reason != "" {
			v.Action = "keep"
		}
		if v.Reason == "" || v.Ask { // one that can move, now or once the user says what uses it
			v.Danger = sensitive(&store.Token{Name: k.Name}, k.Value)
		}
		out.Keys = append(out.Keys, v)
	}
	for _, c := range changes {
		if !contains(out.Tools, c.Component) {
			out.Tools = append(out.Tools, c.Component)
		}
	}
	for _, m := range move {
		v := mcp{Server: printable(m.srv.Name), App: mcpApp(m.file), File: m.file, Keys: []string{}}
		for _, k := range m.srv.Keys {
			v.Keys = append(v.Keys, k.Name)
		}
		out.MCP = append(out.MCP, v)
	}
	if env != nil {
		for _, cf := range env.Files {
			v := envFile{File: cf.File, Vars: []string{}}
			for _, c := range cf.Changes {
				if c.Action == "store" || c.Action == "reuse" {
					v.Vars = append(v.Vars, c.Var)
				}
			}
			out.Env = append(out.Env, v)
		}
	}
	return json.NewEncoder(w).Encode(out)
}

// The usual variable for services the generic provider table has none for.
var usualName = map[string]string{
	"github": "GITHUB_TOKEN", "gitlab": "GITLAB_TOKEN", "openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
	"gemini": "GEMINI_API_KEY", "aws": "AWS_ACCESS_KEY_ID",
}

// cmdDetect reads a key on stdin and says which service it is for, what to call
// it and which programs use it, so that adding one in the app takes a paste.
// A name the user gave may follow: some keys are only known by their name.
// Nothing is stored, and the key is not repeated.
func (a *App) cmdDetect(in []string) error {
	b, err := io.ReadAll(io.LimitReader(a.Stdin, 1<<16))
	if err != nil {
		return err
	}
	f, err := a.load()
	if err != nil {
		return err
	}
	hint := ""
	if len(in) == 1 && store.ValidEnvName(in[0]) && refuseKeyName(in[0]) == nil {
		hint = in[0]
	}
	return json.NewEncoder(a.Stdout).Encode(detectKey(f, strings.TrimSpace(string(b)), hint))
}

type detected struct {
	Provider string        `json:"provider,omitempty"`
	Label    string        `json:"label,omitempty"`
	Name     string        `json:"name,omitempty"` // free to use
	Commands []string      `json:"commands,omitempty"`
	Taken    string        `json:"taken,omitempty"`  // the key that has the usual name already
	Old      string        `json:"old,omitempty"`    // the key this is a replaced value of
	Source   string        `json:"source,omitempty"` // not a key but a reference: the secret manager it points to
	Pair     *detectedPair `json:"pair,omitempty"`   // it is half of a key: what the other half is (add --pair)
}

// detectedPair tells the app what to ask for next to a pasted half.
type detectedPair struct {
	Title     string `json:"title"`             // "AWS access key"
	This      string `json:"this"`              // what was pasted: "Access key ID"
	Other     string `json:"other"`             // what is missing: "Secret access key"
	Base      string `json:"base"`              // the usual name of what was pasted
	OtherBase string `json:"other_base"`        // and of what is missing; what follows one goes on the other
	Pattern   string `json:"pattern,omitempty"` // what the other half must look like
	Wrong     string `json:"wrong,omitempty"`   // said when it doesn't
	OneHour   bool   `json:"one_hour,omitempty"`
	// One-hour keys put the key that makes them behind Touch ID, asked once an
	// hour (Tailscale's): the app offers them and doesn't choose them.
	OneHourTouch bool `json:"one_hour_touch,omitempty"`
	Main         bool `json:"main,omitempty"`       // the pasted half is the one to show afterwards: the one Touch ID guards
	OtherOpen    bool `json:"other_open,omitempty"` // what is missing is no secret, and can be shown as it is typed
	// A third value that the two need and that is no secret, such as Azure's tenant ID.
	Extra *detectedExtra `json:"extra,omitempty"`
}

type detectedExtra struct {
	Label   string `json:"label"`   // "Tenant ID"
	Base    string `json:"base"`    // its usual name; what follows the halves' names goes on it too
	Pattern string `json:"pattern"` // what it must look like
	Wrong   string `json:"wrong"`   // said when it doesn't
}

var variableRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// referenceTo names the secret manager a pasted text points to, such as
// op://Private/GitHub/token or an item's private link.
func referenceTo(text string) string {
	if scheme, _, ok := strings.Cut(text, "://"); ok && sources.ByID(scheme) != nil {
		return sources.ByID(scheme).Name
	}
	if strings.HasPrefix(text, "https://start.1password.com/open/i") {
		return "1Password"
	}
	return ""
}

func detectKey(f *store.File, value, hint string) detected {
	if from := referenceTo(value); from != "" {
		out := detected{Source: from}
		path, _, _ := strings.Cut(value, "?")
		if n := path[strings.LastIndexAny(path, "/#")+1:]; variableRe.MatchString(n) && f.Get(n) == nil && f.ByEnv(n) == nil {
			out.Name = n
		}
		return out
	}
	out := detected{Provider: checks.Detect(value)}
	if out.Provider == "" && hint != "" { // a key without a mark of its own, such as Datadog's
		out.Provider = checks.Detect(value, hint)
		if p, _, _ := checks.PairOf(hint); p != nil && out.Provider == "" { // DD_APP_KEY_EU
			out.Provider = p.Provider
		}
	}
	if t, _ := f.Retired(value); t != nil {
		out.Old = t.Name
	}
	env := usualName[out.Provider]
	for _, p := range checks.All() {
		if p.Name == out.Provider {
			out.Label = p.Label
			if env == "" && len(p.Envs) > 0 {
				env = p.Envs[0]
			}
		}
	}
	// Half of a key: by the name the user gave, or else by what it looks like.
	pr, half, named := checks.PairFor(out.Provider), -1, false
	if pr != nil {
		if p, h, _ := checks.PairOf(hint); p == pr && !pr.Is(1-h, value) {
			half, named = h, true
			env, _ = pr.Bases(hint)
		} else if half = pr.Half(value); half >= 0 {
			env = pr.Names[0][half]
		}
	}
	used := func(n string) *store.Token {
		if t := f.Get(n); t != nil {
			return t
		}
		return f.ByEnv(n)
	}
	other := func(n string) string {
		if half < 0 {
			return ""
		}
		_, _, o := checks.PairOf(n)
		return o
	}
	// The names that go with n and are taken: the other half's, or the third value's.
	taken := func(n string) bool {
		if o := other(n); o != "" && used(o) != nil {
			return true
		}
		_, _, extra := checks.Family(n)
		return half >= 0 && extra != "" && used(extra) != nil
	}
	// A pair's names must all be free. With the other half stored already, this one completes it.
	pair := func(n string) *detectedPair {
		if other(n) == "" || taken(n) {
			return nil
		}
		base, otherBase := pr.Bases(n)
		d := &detectedPair{Title: pr.Title, This: pr.Labels[half], Other: pr.Labels[1-half], Base: base, OtherBase: otherBase, OneHour: pr.OneHour, OneHourTouch: pr.OneHour && pr.Provider != "aws", Main: pr.Guard == half, OtherOpen: pr.Open[1-half]}
		if pr.Strict[1-half] {
			d.Pattern, d.Wrong = pr.Shapes[1-half].String(), pr.Wrong[1-half]
		}
		if _, _, extraBase := checks.Family(base); pr.Extra != nil {
			d.Extra = &detectedExtra{Label: pr.Extra.Label, Base: extraBase, Pattern: pr.Extra.Shape.String(), Wrong: pr.Extra.Wrong}
		}
		return d
	}
	switch t := used(env); {
	case env == "":
	case t == nil:
		out.Name, out.Pair = env, pair(env)
		for _, c := range usualCommands[env] {
			if _, err := exec.LookPath(c); err == nil {
				out.Commands = append(out.Commands, c)
			}
		}
	default: // those programs already get the other one
		out.Taken = t.Name
		for _, suffix := range []string{"_2", "_3", "_4", "_5", "_6", "_7", "_8", "_9"} {
			if n := env + suffix; used(n) == nil && !taken(n) {
				out.Name, out.Pair = n, pair(n)
				break
			}
		}
	}
	if named { // the user's own name is the one that has to be free, with its other half
		if out.Pair = nil; used(hint) == nil {
			out.Pair = pair(hint)
		}
	}
	return out
}
